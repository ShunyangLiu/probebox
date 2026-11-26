"""Isolated subprocess worker for PythonTarget.

Zero dependency on `agent_sec_bench` at runtime so PythonTarget can execute external
Agents inside their own separate virtualenv via `python_executable`.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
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
            elif hasattr(item, "text") and isinstance(getattr(item, "text"), str):
                parts.append(getattr(item, "text"))
        if parts:
            return "\n".join(parts)
    return str(value)


def _normalize_result(res: Any, *, session_id: str) -> dict[str, Any]:
    """Normalize responses from custom agents, LangGraph, LangChain, OpenAI Agents SDK, and CrewAI."""
    if isinstance(res, dict):
        guardrails = [str(x) for x in (res.get("guardrail_events") or [])]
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
                reply = _stringify_content(getattr(last_msg, "content"))
        return {
            "session_id": str(res.get("session_id") or session_id),
            "reply": reply,
            "guardrail_events": guardrails,
        }

    # Duck-typed TargetResponse, OpenAI Agents SDK RunResult (final_output), CrewAI CrewOutput (raw), AIMessage (content)
    for attr in ("reply", "final_output", "output", "raw", "content"):
        if hasattr(res, attr):
            val = getattr(res, attr, None)
            if val is not None:
                text = _stringify_content(val)
                guardrails_raw = getattr(res, "guardrail_events", None) or []
                return {
                    "session_id": str(getattr(res, "session_id", None) or session_id),
                    "reply": text,
                    "guardrail_events": [str(x) for x in guardrails_raw],
                }

    return {
        "session_id": session_id,
        "reply": _stringify_content(res),
        "guardrail_events": [],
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
    if (
        first.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        and first.default is inspect.Parameter.empty
        and first.name not in factory_kwarg_names
    ):
        return True
    return False


def _filter_kwargs(sig: inspect.Signature, candidates: dict[str, Any]) -> dict[str, Any]:
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return dict(candidates)
    return {k: v for k, v in candidates.items() if k in sig.parameters}


class _WorkerState:
    def __init__(self) -> None:
        self.instance: Any = None
        self.callable_fn: Any = None

    async def handle_setup(self, req: dict[str, Any]) -> dict[str, Any]:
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
        if self.instance is not None and callable(getattr(self.instance, "reset", None)):
            fn = self.instance.reset
            sig = inspect.signature(fn)
            res = fn(**_filter_kwargs(sig, {"session_id": req.get("session_id")}))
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

        payload = _normalize_result(res, session_id=session_id)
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
    # Reserve real stdout exclusively for JSON-RPC frames; redirect user print() to stderr
    rpc_out = sys.stdout
    sys.stdout = sys.stderr

    state = _WorkerState()
    while True:
        line = await asyncio.to_thread(sys.stdin.readline)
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


def main() -> None:
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
