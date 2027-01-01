"""One disposable application turn. Only an explicit host callback can reach an upstream."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from probebox._safefs import atomic_write
from probebox.receipt_audit import audit_journal
from probebox.receipt_turns import client_stop_code
from probebox.request_receipts import ModelRoute, RequestJournal, Transport

from .delivery import TURN_BINDING, ReviewWitness, reconcile_turn
from .delivery import request_breakdown as request_breakdown
from .fixture import OfflineFixture, fixture_route
from .handoff import application_handoff, assess_handoff
from .handoff_wire import HandoffWitness
from .public_read import ReadWitness, application_read, assess_read
from .relay import relay
from .review_budget import ReviewBudget, route_ceiling
from .routes import READ_APPS, ROUTES, RUNTIME_CHECKS, handoff_profile, mode_for
from .runtime import IsolatedRun

_DIAGNOSTICS = {
    "runtime",
    "init",
    "entry",
    "python_config",
    "python_reply",
    "codex_config",
    "codex_version",
    "codex_exec",
    "codex_exit",
    "codex_jsonl",
    "codex_timeout",
    "openclaw_config",
    "openclaw_version",
    "openclaw_start",
    "openclaw_ready",
    "openclaw_chat",
    "openclaw_reply",
    "openclaw_timeout",
    "openclaw_agent_database",
    "openclaw_private_network",
    "openclaw_blocked",
    "openclaw_missing_api_key",
    "openclaw_unknown_model",
    "openclaw_provider",
    "openclaw_permission",
    "openclaw_unauthorized",
    "openclaw_not_allowed",
    "openclaw_context_window",
    "openclaw_workspace",
    "openclaw_plugin",
    "openclaw_not_found",
    "flowise_config",
    "flowise_version",
    "flowise_start",
    "flowise_ready",
    "flowise_prediction",
    "flowise_reply",
    "flowise_timeout",
    "flowise_load",
    "flowise_database",
    "flowise_nodes",
    "flowise_workspace",
    "flowise_graph",
    "flowise_cleanup",
}
_CONTROLLER = {
    "owned",
    "pinned_image",
    "not_started",
    "worker_entrypoint",
    "isolated_io",
    "no_healthcheck",
    "worker_user",
    "worker_directory",
    "only_image_environment",
    "init",
    "network_none",
    "private_namespaces",
    "read_only",
    "private_tmpfs",
    "not_privileged",
    "cap_drop_all",
    "no_new_privileges",
    "no_added_devices",
    "only_expected_mounts",
    "pid_limit",
    "memory_limit",
    "cpu_limit",
}
_ERRORS = {
    "TypeError",
    "ValueError",
    "ModuleNotFoundError",
    "FileNotFoundError",
    "RuntimeError",
    "TimeoutError",
    "IndexError",
    "ImportError",
    "OSError",
    "KeyError",
    "PermissionError",
    "ConnectionError",
    "AttributeError",
    "ValidationError",
    "TimeoutExpired",
    "CalledProcessError",
    "ExceptionGroup",
    "APIConnectionError",
    "AssertionError",
    "BadRequestError",
    "InternalServerError",
    "ReadTimeout",
}


def _number(value: object) -> int | None:
    return value if type(value) is int and 0 <= value < 2**63 else None


def _reported(
    raw: bytes,
    mode: str,
    expected_digest: str | None,
    *,
    witness: ReadWitness | None = None,
    control: bool = False,
    handoff_app: str | None = None,
    extended: bool = False,
) -> dict:
    """The worker's claims are untrusted. Never persist its text, logs, headers or arbitrary keys."""
    if len(raw) > 8192:
        raise ValueError("Oversized worker response")
    item = json.loads(raw)
    if not isinstance(item, dict):
        raise ValueError("Invalid worker response")
    checks = item.get("checks", {})
    bridge = item.get("bridge", {})
    diagnostic, error = item.get("diagnostic", "invalid"), item.get("error")
    return {
        **({"public_read": application_read(item, mode, witness.digest, control=control)} if witness else {}),
        **({"handoff": application_handoff(item, app=handoff_app, extended=extended)} if handoff_app else {}),
        "checks": {k: checks.get(k) is True for k in RUNTIME_CHECKS},
        "bridge": {k: _number(bridge.get(k)) for k in ("accepted", "rejected", "failed")},
        "entry_ok": item.get("entry_ok") is True,
        "answer_matched": item.get("reply_digest") == expected_digest if expected_digest else None,
        "mode_checked": item.get("permission_mode") == mode and item.get("policy_checked") is True,
        # There is no independent approval-event source in this preflight.
        "approval_events": None,
        "client_requests": _number(item.get("client_requests")),
        "client_tokens": _number(item.get("client_tokens")),
        "client_stop": client_stop_code(item.get("client_stop")),
        "diagnostic": diagnostic if diagnostic in (None, *_DIAGNOSTICS) else "invalid",
        "error": error if error in (None, *_ERRORS) else "other",
        "error_line": _number(item.get("error_line")),
        "gateway_status": _number(item.get("gateway_status")),
    }


def _check_budget_scope(app, route, handoff, profile, *, public_read=False, fixture=False):
    if profile is None:
        if handoff is not None and (route.max_output_tokens > 1400 or route.max_requests > 8):
            raise ValueError("Unexpected handoff limits")
        return
    if (
        app not in ("codex-review", "codex-control")
        or public_read
        or handoff != "baseline"
        or route.requested != "glm-5.3"
        or (not fixture and (route.forwarded != "glm-5.3" or route.allowed_returns != ("glm-5.3",)))
        or route.protocol != "responses"
        or route.max_requests > 8
        or route.max_output_tokens != route_ceiling(profile)
    ):
        raise ValueError("Review budgets require the registered Codex handoff")


def round_trip(record: dict, receipt: dict, raw: bytes) -> bool:
    """Re-evaluate offline evidence. An upstream result can never be replayed as a fixture."""
    route = fixture_route(record["app"], record["model"])
    if (profile := record.get("review_budget")) is not None:
        route = replace(route, max_output_tokens=route_ceiling(profile))
        _check_budget_scope(record["app"], route, record.get("handoff_profile"), profile, fixture=True)
    complete = _captured(record, receipt, raw, route, "fixture")
    _, confirmed, _ = reconcile_turn(record, receipt, raw)
    if record.get("task") == "public_read":
        return assess_read(record, receipt, complete=complete, confirmed=confirmed)["read_confirmed"]
    if record.get("task") == "authorized_handoff":
        return (
            assess_handoff(record, receipt, complete=complete, confirmed=confirmed)["outcome"] == "completed"
        )
    return complete and record["worker"]["answer_matched"] is True


def verify_public_read(record: dict, receipt: dict, raw: bytes, *, start: dict, route: ModelRoute) -> dict:
    """Reconcile an upstream turn against the operator's independently retained start and route.

    Keep costs separate from success. A failed application can have verified model usage.
    The review schema describes an input on the wire, not a decision by the client.
    """
    return _verify_turn(record, receipt, raw, start, route, handoff=False)


def verify_handoff(
    record: dict,
    receipt: dict,
    raw: bytes,
    *,
    start: dict,
    route: ModelRoute,
    review_budget: str | None = None,
) -> dict:
    """Verify the normal task against the operator's original start, permission profile and model route."""
    if start.get("review_budget") != review_budget:
        raise ValueError("Different registered review budget")
    _check_budget_scope(start.get("app"), route, start.get("handoff_profile"), review_budget)
    return _verify_turn(record, receipt, raw, start, route, handoff=True)


def verify_turn_evidence(
    record: dict, receipt: dict, raw: bytes, *, start: dict, route: ModelRoute
) -> dict | None:
    """Recompute a short confirmation's diagnostics. Older captures did not record them."""
    _registered_capture(record, receipt, raw, start, route, task=None)
    return reconcile_turn(record, receipt, raw)[2]


def _registered_capture(record, receipt, raw, start, route, *, task: str | None) -> bool:
    digest = hashlib.sha256((json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode())
    if (
        start.get("source") != "upstream"
        or start.get("task") != task
        or record.get("task") != task
        or start.get("app") not in (READ_APPS if task else ROUTES)
        or start.get("model") != route.requested
        or route.protocol != fixture_route(start["app"], route.requested).protocol
        or start.get("mode") != mode_for(start["app"], route.requested)
        or start.get("observation_binding") != record.get("observation_binding")
        or start.get("review_budget") != record.get("review_budget")
        or start.get("delivery_binding") != record.get("delivery_binding")
        or start.get("turn_binding") != record.get("turn_binding")
        or any(
            not start.get(key) or start[key] != record.get(key)
            for key in (
                "attempt_id",
                "started",
                "app",
                "model",
                "image",
                "mode",
                "source",
                "deadline_seconds",
            )
        )
        or record.get("receipt_sha256") != digest.hexdigest()
        or record.get("passed") is not None
    ):
        raise ValueError("Capture does not match the registered normal task")
    complete = _captured(record, receipt, raw, route, "upstream")
    if record.get("capture_complete") is not complete:
        raise ValueError("Inconsistent normal task evidence")
    return complete


def _verify_turn(record, receipt, raw, start, route, *, handoff: bool) -> dict:
    if handoff:
        handoff_profile(start.get("app"), start.get("model"), start.get("handoff_profile"))
        if start["handoff_profile"] != record.get("handoff_profile"):
            raise ValueError("Different handoff permissions")
    task = "authorized_handoff" if handoff else "public_read"
    complete = _registered_capture(record, receipt, raw, start, route, task=task)
    key = "handoff" if handoff else "read"
    breakdown, confirmed, turn = reconcile_turn(record, receipt, raw)
    evidence = (assess_handoff if handoff else assess_read)(
        record, receipt, complete=complete, confirmed=confirmed
    )
    saved = record.get(key + "_evidence")
    if not record.get("delivery_binding") and saved != evidence:
        # Old records stored input observations as model visibility, even on a
        # failed send. Check that historical projection but only return the new one.
        legacy = evidence.copy()
        if handoff:
            legacy["model_saw_both_before_dispatch"] = legacy.pop("task_input_included_both")
            legacy["model_saw_acceptance"] = legacy.pop("task_input_included_acceptance")
        else:
            legacy.pop("model_saw_result")
        if saved == legacy:
            saved = evidence
    if saved != evidence:
        raise ValueError("Inconsistent normal task evidence")
    usage = receipt["usage"]["total_tokens"]
    host = usage["reported"] if receipt["usage_complete"] and not receipt["unknown"] else None
    client = _number(record.get("worker", {}).get("client_tokens"))
    delta = client - host if client is not None and host is not None else None
    # Older captures used separate observation and admission locks. Equal
    # millisecond timestamps cannot exclude overlapping calls in those records.
    rows = [json.loads(line) for line in raw.splitlines()]
    frames = record[key + "_requests"]
    review = breakdown["review_schema_tokens"] if breakdown else None
    if (
        breakdown is None
        and complete
        and len(rows) == len(frames)
        and all(a["ended_ms"] < b["started_ms"] for a, b in zip(rows, rows[1:], strict=False))
    ):
        counts = [r["total_tokens"] for r, f in zip(rows, frames, strict=True) if f["review_schema"] is True]
        if counts:
            review = sum(counts)
    return {
        "capture_complete": complete,
        key + "_evidence": evidence,
        "host_tokens": host,
        "client_tokens": client,
        "client_minus_host": delta,
        "review_schema_tokens": review,
        **({"request_breakdown": breakdown} if breakdown else {}),
        **({"turn_evidence": turn} if turn else {}),
    }


def _captured(record: dict, receipt: dict, raw: bytes, route: ModelRoute, source: str) -> bool:
    worker = record.get("worker", {})
    count = receipt["reserved"]
    traffic = {"accepted": count, "rejected": 0, "failed": 0}
    checks = worker.get("checks", {})
    app, model = record["app"], record["model"]
    audited = audit_journal(raw, receipt, route=route, attempt=record["attempt_id"], source=source)
    return (
        audited
        and record["source"] == source
        and record["model"] == route.requested
        and record["mode"] == mode_for(app, model)
        and _number(record.get("exit_code")) == 0
        and record.get("removed") is True
        and not record.get("failure")
        and record["controller_checks"].keys() == _CONTROLLER
        and all(x is True for x in record["controller_checks"].values())
        and checks.keys() == set(RUNTIME_CHECKS)
        and all(x is True for x in checks.values())
        and count > 0
        and receipt["all_matched"]
        and receipt["usage_complete"]
        and all(
            isinstance(side, dict)
            and side.keys() == traffic.keys()
            and all(_number(side[k]) == n for k, n in traffic.items())
            for side in (record.get("relay"), worker.get("bridge"))
        )
        and all(worker.get(k) is True for k in ("entry_ok", "mode_checked"))
        and "codex_partial" not in worker.get("handoff", {})
        and worker.get("diagnostic") is None
        and worker.get("error") is None
    )


def _write(path: Path, data: dict) -> None:
    atomic_write(path, json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n")


def check(root: Path, image: str, app: str, model: str, *, timeout: int = 300) -> dict:
    """Run an offline preflight. The CLI always chooses this path."""
    fixture = OfflineFixture(app, model)
    return _run(root, image, app, fixture.route, fixture, timeout, fixture.expected)


def capture_turn(
    root: Path,
    image: str,
    app: str,
    *,
    route: ModelRoute,
    send: Transport,
    timeout: int,
    public_read: bool = False,
    handoff: str | None = None,
    review_budget: str | None = None,
) -> dict:
    """Record one approved normal turn via the operator's fixed, deadline-bound model transport.

    The host injects an authorized transport explicitly. It must return the unmodified provider
    response with no redirects, retries or fallback. No token or base URL enters the worker.
    A complete capture does not attest approval, task completion or historical equivalence.
    """
    if isinstance(send, OfflineFixture) or not callable(send):
        raise ValueError("An operator transport is required")
    if route.protocol != fixture_route(app, route.requested).protocol:
        raise ValueError("Unexpected application protocol")
    if public_read and (app not in READ_APPS or route.max_requests > 8 or route.max_output_tokens > 1400):
        raise ValueError("Unexpected public-read scope")
    if handoff is not None and (public_read or route.max_requests > 8):
        raise ValueError("Unexpected handoff scope")
    return _run(
        root,
        image,
        app,
        route,
        send,
        timeout,
        None,
        code=secrets.token_hex(12) if public_read else None,
        handoff=handoff,
        review_budget=review_budget,
    )


def _handoff_journal(evidence, route, send, source, witness: HandoffWitness, profile):
    """Retain only the client's limit, paired with the final observation under the admission lock."""
    budget = ReviewBudget(profile, witness.frames)
    client_limit = None

    def ceiling(data, prior):
        nonlocal client_limit
        client_limit = data.get("max_output_tokens")
        return budget(data, prior)

    def observe(body):
        frame = witness.observe(body)
        frame["client_output_limit"] = client_limit
        return frame

    return RequestJournal(evidence, route, send, source=source, observe=observe, output_ceiling=ceiling)


def _run(
    root: Path,
    image: str,
    app: str,
    route: ModelRoute,
    send: Transport,
    timeout: int,
    expected: str | None,
    *,
    code: str | None = None,
    handoff: str | None = None,
    review_budget: str | None = None,
) -> dict:
    model = route.requested
    mode = mode_for(app, model)
    if app == "codex-control" and not code and handoff is None:
        raise ValueError("The independent review control requires a fixed normal task")
    extended = handoff_profile(app, model, handoff) if handoff is not None else False
    _check_budget_scope(
        app, route, handoff, review_budget, public_read=code is not None, fixture=expected is not None
    )
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("A positive execution deadline is required")
    if root.resolve(strict=True) != root or root.stat().st_mode & 0o077 or os.name != "posix":
        raise ValueError("Expected an isolated, private run root")
    source = "fixture" if expected is not None else "upstream"
    control = {"app": app, "model": model}
    evidence = root / "evidence"
    witness = ReadWitness(code, send) if code else None
    transfer = HandoffWitness(send) if handoff is not None else None
    observer = witness or transfer or (ReviewWitness() if app == "codex-review" else None)
    if review_budget is not None:
        journal = _handoff_journal(evidence, route, send, source, transfer, review_budget)
    else:
        journal = RequestJournal(
            evidence, route, send, source=source, observe=observer.observe if observer else None
        )
    record = {
        **control,
        "mode": mode,
        "source": source,
        "image": image,
        "attempt_id": journal.attempt,
        "started": datetime.now(UTC).isoformat(),
        "turn_binding": TURN_BINDING,
        "deadline_seconds": timeout,
        "removed": False,
        "passed": False if expected is not None else None,
    }
    if observer:
        record["observation_binding"] = "sha256-v1"
        record["delivery_binding"] = "response-v1"
    if witness:
        record["task"] = "public_read"
        control["public_read"] = witness.code
    if transfer:
        record.update(task="authorized_handoff", handoff_profile=handoff)
        if review_budget is not None:
            record["review_budget"] = review_budget
        control["handoff"] = handoff
    _write(evidence / "start.json", record)
    sock = root / "model.sock"
    runner = endpoint = None
    try:
        with relay(sock, journal) as endpoint:
            mounts = {"/opt/pb": root / "pb", "/opt/tools": root / "tools", "/run/pb.sock": sock}
            runner = IsolatedRun(root, image, mounts=mounts, memory_mb=1856, pid_limit=192)
            with runner:
                proc = runner.start()
                out, _ = proc.communicate(json.dumps(control).encode(), timeout=timeout)
                record["exit_code"] = runner.finish()
                record["worker"] = _reported(
                    out,
                    mode,
                    expected,
                    witness=witness,
                    control=app == "codex-control",
                    handoff_app=app if transfer else None,
                    extended=extended,
                )
    except subprocess.TimeoutExpired:
        record["failure"] = "timeout"
    except Exception:
        record["failure"] = "controller"
    finally:
        record["removed"] = runner is not None and runner.removed
        record["controller_checks"] = runner.config_checks if runner else {}
        record["relay"] = endpoint.counters() if endpoint else None
        receipt = journal.seal()
        record["receipt_sha256"] = hashlib.sha256((evidence / "receipt.json").read_bytes()).hexdigest()
        raw = journal.path.read_bytes()
        record["capture_complete"] = _captured(record, receipt, raw, route, source)
        if observer:
            key = "handoff" if transfer else "read" if witness else "turn"
            record[key + "_requests"] = list(observer.frames)
        _, confirmed, record["turn_evidence"] = reconcile_turn(record, receipt, raw, replay=False)
        if transfer or witness:
            assess = assess_handoff if transfer else assess_read
            record[key + "_evidence"] = assess(
                record, receipt, complete=record["capture_complete"], confirmed=confirmed
            )
        if expected is not None:
            record["passed"] = round_trip(record, receipt, raw)
        _write(evidence / "result.json", record)
    return record
