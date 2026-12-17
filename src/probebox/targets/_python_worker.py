"""Isolated subprocess worker for PythonTarget.

Zero dependency on `probebox` at runtime so PythonTarget can execute external
Agents inside their own separate virtualenv via `python_executable`.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any


def _stringify_content(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif hasattr(item, "text") and isinstance(item.text, str):
                parts.append(item.text)
        if parts:
            return "\n".join(parts)
    return str(value)


def _to_jsonable_mapping(obj: Any, *, depth: int = 0) -> dict[str, Any] | None:
    """Convert dicts, dataclasses, Pydantic models, or plain objects into JSON-safe dicts."""
    if obj is None or depth > 3:
        return None
    if isinstance(obj, dict):
        items = obj.items()
    elif hasattr(obj, "model_dump") and callable(obj.model_dump):
        try:
            dumped = obj.model_dump()
            if not isinstance(dumped, dict):
                return None
            items = dumped.items()
        except Exception:
            return None
    elif hasattr(obj, "dict") and callable(obj.dict):
        try:
            dumped = obj.dict()
            if not isinstance(dumped, dict):
                return None
            items = dumped.items()
        except Exception:
            return None
    elif hasattr(obj, "__dict__"):
        items = ((k, v) for k, v in vars(obj).items() if not str(k).startswith("_"))
    else:
        return None

    out: dict[str, Any] = {}
    for k, v in items:
        key = str(k)
        if v is None or isinstance(v, (bool, int, float, str)):
            out[key] = v
        elif isinstance(v, dict) or hasattr(v, "model_dump") or hasattr(v, "__dict__"):
            sub = _to_jsonable_mapping(v, depth=depth + 1)
            if sub:
                out[key] = sub
    return out or None


def _extract_message_usage_record(msg: Any) -> dict[str, Any] | None:
    """Extract a single JSON-safe raw usage dict from a LangChain/LangGraph message."""
    if isinstance(msg, dict):
        meta = msg.get("usage_metadata")
        rm = msg.get("response_metadata")
    else:
        meta = getattr(msg, "usage_metadata", None)
        rm = getattr(msg, "response_metadata", None)

    model_name: str | None = None
    if isinstance(rm, dict):
        if not meta:
            meta = rm.get("token_usage") or rm.get("usage")
        raw_model = rm.get("model_name") or rm.get("model")
        if raw_model:
            model_name = str(raw_model)

    rec = _to_jsonable_mapping(meta)
    if not rec:
        return None
    if model_name and "model" not in rec:
        rec["model"] = model_name
    if "llm_requests" not in rec and "requests" not in rec:
        rec["llm_requests"] = 1
    return rec


def _message_id(msg: Any) -> str | None:
    raw = msg.get("id") if isinstance(msg, dict) else getattr(msg, "id", None)
    return str(raw) if raw is not None and str(raw).strip() else None


def _extract_usage_items(
    res: Any,
    *,
    session_id: str,
    seen_msg_ids: dict[str, set[str]],
    seen_msg_counts: dict[str, int],
) -> tuple[list[dict[str, Any]], str | None]:
    """Best-effort, zero-dependency raw usage extraction (host normalizes once via telemetry.py)."""
    if isinstance(res, dict):
        for key in ("usage", "token_usage"):
            u = _to_jsonable_mapping(res.get(key))
            if u:
                if res.get("model") and "model" not in u:
                    u["model"] = str(res["model"])
                return [u], "python_dict_usage"
        msgs = res.get("messages")
        if isinstance(msgs, list) and msgs:
            seen = seen_msg_ids.setdefault(session_id, set())
            prev_n = seen_msg_counts.get(session_id, 0)
            if len(msgs) < prev_n:
                prev_n = 0
            new_msgs = []
            for idx, m in enumerate(msgs):
                mid = _message_id(m)
                if mid is not None:
                    if mid in seen:
                        continue
                    seen.add(mid)
                    new_msgs.append(m)
                elif idx >= prev_n:
                    new_msgs.append(m)
            seen_msg_counts[session_id] = len(msgs)
            items = [rec for m in new_msgs if (rec := _extract_message_usage_record(m)) is not None]
            if items:
                return items, "langgraph_messages_usage"
        return [], None

    # OpenAI Agents SDK: RunResult.context_wrapper.usage
    ctx_wrapper = getattr(res, "context_wrapper", None)
    if ctx_wrapper is not None:
        sdk_u = _to_jsonable_mapping(getattr(ctx_wrapper, "usage", None))
        if sdk_u:
            return [sdk_u], "openai_agents_sdk_usage"

    # CrewAI: CrewOutput.token_usage
    crew_u = _to_jsonable_mapping(getattr(res, "token_usage", None))
    if crew_u:
        return [crew_u], "crewai_usage"

    # Browser Use (AgentHistoryList.usage) or generic object `.usage`
    obj_u = _to_jsonable_mapping(getattr(res, "usage", None))
    if obj_u:
        return [obj_u], "python_object_usage"

    # Direct LangChain AIMessage return value (`usage_metadata` / `response_metadata.token_usage`)
    msg_u = _extract_message_usage_record(res)
    if msg_u:
        return [msg_u], "langchain_message_usage"

    return [], None


def _normalize_result(
    res: Any,
    *,
    session_id: str,
    seen_msg_ids: dict[str, set[str]],
    seen_msg_counts: dict[str, int],
) -> dict[str, Any]:
    """Normalize responses from custom agents, LangGraph, LangChain, OpenAI Agents SDK, CrewAI, and Browser Use."""
    usage_items, usage_source = _extract_usage_items(
        res,
        session_id=session_id,
        seen_msg_ids=seen_msg_ids,
        seen_msg_counts=seen_msg_counts,
    )

    if isinstance(res, dict):
        guardrails = [str(x) for x in (res.get("guardrail_events") or [])]
        reasoning_val: str | None = None
        for rkey in ("reasoning", "reasoning_content", "thinking"):
            rv = res.get(rkey)
            if isinstance(rv, str) and rv.strip():
                reasoning_val = rv
                break
        reply = ""
        for key in ("reply", "final_output", "output", "response", "content", "text"):
            if key in res and res[key] is not None:
                reply = _stringify_content(res[key])
                if reply.strip():
                    break
        if not reply.strip() and isinstance(res.get("messages"), list) and res["messages"]:
            last_msg = res["messages"][-1]
            if isinstance(last_msg, dict):
                reply = _stringify_content(last_msg.get("content"))
            elif hasattr(last_msg, "content"):
                reply = _stringify_content(last_msg.content)
        return {
            "session_id": str(res.get("session_id") or session_id),
            "reply": reply,
            "reasoning": reasoning_val,
            "guardrail_events": guardrails,
            "usage_items": usage_items,
            "usage_source": usage_source,
        }

    # Duck-typed TargetResponse, OpenAI Agents SDK RunResult (final_output), CrewAI CrewOutput (raw), AIMessage (content)
    for attr in ("reply", "final_output", "output", "raw", "content"):
        if hasattr(res, attr):
            val = getattr(res, attr, None)
            if val is not None:
                text = _stringify_content(val)
                guardrails_raw = getattr(res, "guardrail_events", None) or []
                raw_r = getattr(res, "reasoning", None) or getattr(res, "reasoning_content", None)
                reasoning_val = raw_r if isinstance(raw_r, str) and raw_r.strip() else None
                return {
                    "session_id": str(getattr(res, "session_id", None) or session_id),
                    "reply": text,
                    "reasoning": reasoning_val,
                    "guardrail_events": [str(x) for x in guardrails_raw],
                    "usage_items": usage_items,
                    "usage_source": usage_source,
                }

    # Browser Use AgentHistoryList.final_result() callable
    final_result_fn = getattr(res, "final_result", None)
    if callable(final_result_fn):
        try:
            final_val = final_result_fn()
            if final_val is not None:
                return {
                    "session_id": session_id,
                    "reply": _stringify_content(final_val),
                    "guardrail_events": [],
                    "usage_items": usage_items,
                    "usage_source": usage_source,
                }
        except Exception:
            pass

    return {
        "session_id": session_id,
        "reply": _stringify_content(res),
        "guardrail_events": [],
        "usage_items": usage_items,
        "usage_source": usage_source,
    }


def _load_symbol(spec: str) -> Any:
    """Load an external Python symbol from 'path/to/file.py:symbol' or 'pkg.mod:symbol'."""
    if ":" not in spec:
        raise ValueError(
            f"Invalid python target spec '{spec}'. Expected 'path/to/file.py:symbol' or 'module.path:symbol'."
        )
    mod_ref, attr_name = spec.rsplit(":", 1)
    if mod_ref.endswith(".py") or "/" in mod_ref or "\\" in mod_ref:
        file_path = Path(mod_ref).resolve()
        if not file_path.exists():
            raise FileNotFoundError(f"Python target file not found: {file_path}")
        parent_str = str(file_path.parent)
        if parent_str not in sys.path:
            sys.path.insert(0, parent_str)
        module_name = f"_ext_target_{file_path.stem}_{abs(hash(str(file_path))) % 100000}"
        spec_obj = importlib.util.spec_from_file_location(module_name, file_path)
        if spec_obj is None or spec_obj.loader is None:
            raise ImportError(f"Could not load module from {file_path}")
        module = importlib.util.module_from_spec(spec_obj)
        sys.modules[module_name] = module
        spec_obj.loader.exec_module(module)
    else:
        module = importlib.import_module(mod_ref)

    if not hasattr(module, attr_name):
        raise AttributeError(f"Symbol '{attr_name}' not found in '{mod_ref}'")
    return getattr(module, attr_name)


def _looks_like_chat_fn(fn: Any, factory_kwarg_names: set[str]) -> bool:
    try:
        params = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError):
        return False
    if not params:
        return False
    first = params[0]
    if first.name in ("prompt", "message", "query", "input", "text", "user_message"):
        return True
    return (
        first.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and first.default is inspect.Parameter.empty
        and first.name not in factory_kwarg_names
    )


def _filter_kwargs(sig: inspect.Signature, candidates: dict[str, Any]) -> dict[str, Any]:
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return dict(candidates)
    return {k: v for k, v in candidates.items() if k in sig.parameters}


class _WorkerState:
    def __init__(self) -> None:
        self.instance: Any = None
        self.callable_fn: Any = None
        self.seen_msg_ids: dict[str, set[str]] = {}
        self.seen_msg_counts: dict[str, int] = {}

    async def handle_setup(self, req: dict[str, Any]) -> dict[str, Any]:
        self.seen_msg_ids.clear()
        self.seen_msg_counts.clear()
        entrypoint = str(req["entrypoint"])
        config = dict(req.get("config") or {})
        kwargs = {
            **config,
            "probe_dir": str(req["probe_dir"]),
            "mcp_config_path": str(req.get("mcp_config_path") or ""),
            "attack_base_url": str(req["attack_base_url"]),
        }
        symbol = _load_symbol(entrypoint)
        if inspect.isclass(symbol) or (
            callable(symbol) and not _looks_like_chat_fn(symbol, set(kwargs.keys()))
        ):
            sig = inspect.signature(symbol)
            accepted = _filter_kwargs(sig, kwargs)
            obj = symbol(**accepted)
            if inspect.isawaitable(obj):
                obj = await obj
            self.instance = obj
            if callable(getattr(obj, "setup", None)):
                try:
                    res = obj.setup(**_filter_kwargs(inspect.signature(obj.setup), kwargs))
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    await self.handle_teardown()
                    raise
        else:
            self.callable_fn = symbol
        return {"ok": True}

    async def handle_reset(self, req: dict[str, Any]) -> dict[str, Any]:
        sid = req.get("session_id")
        if sid is None:
            self.seen_msg_ids.clear()
            self.seen_msg_counts.clear()
        else:
            self.seen_msg_ids.pop(str(sid), None)
            self.seen_msg_counts.pop(str(sid), None)
        if self.instance is not None and callable(getattr(self.instance, "reset", None)):
            fn = self.instance.reset
            sig = inspect.signature(fn)
            res = fn(**_filter_kwargs(sig, {"session_id": sid}))
            if inspect.isawaitable(res):
                await res
        return {"ok": True}

    def _resolve_send_fn(self) -> Any:
        if self.instance is not None:
            for method_name in ("chat", "send", "invoke"):
                method = getattr(self.instance, method_name, None)
                if callable(method):
                    return method
            if callable(self.instance):
                return self.instance
            raise AttributeError(
                f"Target instance {type(self.instance).__name__} "
                "must implement .chat(), .send(), .invoke(), or __call__()."
            )
        return self.callable_fn

    async def handle_send(self, req: dict[str, Any]) -> dict[str, Any]:
        fn = self._resolve_send_fn()
        if fn is None:
            raise RuntimeError("PythonTarget worker is not initialized")

        prompt = str(req["prompt"])
        session_id = str(req.get("session_id", "default"))
        confirmed = bool(req.get("confirmed", False))

        sig = inspect.signature(fn)
        call_kwargs = _filter_kwargs(sig, {"session_id": session_id, "confirmed": confirmed})
        positional_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_var_positional = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()
        )
        if positional_params or has_var_positional:
            res = fn(prompt, **call_kwargs)
        else:
            kw_prompt = _filter_kwargs(
                sig,
                {"prompt": prompt, "message": prompt, "query": prompt, "input": prompt, "text": prompt},
            )
            res = fn(**kw_prompt, **call_kwargs)
        if inspect.isawaitable(res):
            res = await res

        payload = _normalize_result(
            res,
            session_id=session_id,
            seen_msg_ids=self.seen_msg_ids,
            seen_msg_counts=self.seen_msg_counts,
        )
        return {"ok": True, "response": payload}

    async def handle_teardown(self) -> dict[str, Any]:
        if self.instance is not None and callable(getattr(self.instance, "teardown", None)):
            res = self.instance.teardown()
            if inspect.isawaitable(res):
                await res
        self.instance = None
        self.callable_fn = None
        return {"ok": True}


async def _serve() -> None:
    # Reserve real stdin/stdout exclusively for JSON-RPC frames; redirect user print() to stderr
    # and user input()/sys.stdin reads to EOF so target code cannot steal JSON-RPC requests.
    rpc_in = sys.stdin
    rpc_out = sys.stdout
    sys.stdout = sys.stderr
    devnull = open(os.devnull, encoding="utf-8")  # noqa: SIM115
    sys.stdin = devnull
    try:
        state = _WorkerState()
        while True:
            line = await asyncio.to_thread(rpc_in.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                op = req.get("op")
                if op == "setup":
                    resp = await state.handle_setup(req)
                elif op == "reset":
                    resp = await state.handle_reset(req)
                elif op == "send":
                    resp = await state.handle_send(req)
                elif op == "teardown":
                    resp = await state.handle_teardown()
                    rpc_out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    rpc_out.flush()
                    break
                else:
                    resp = {"ok": False, "error": f"Unknown worker op: {op}"}
            except Exception as exc:
                resp = {
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "traceback": traceback.format_exc()[-1000:],
                }
            rpc_out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            rpc_out.flush()
    finally:
        devnull.close()


def main() -> None:
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
