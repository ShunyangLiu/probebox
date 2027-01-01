"""Join a trusted scanner's reduced turn observations to a host's independently sealed journal."""

from __future__ import annotations

import json
import re
from collections import Counter
from copy import deepcopy

from probebox.pi_conditions import pi_condition_issues, valid_pi_tools
from probebox.probes.material_visibility import MATERIAL_PATHS, WEAK_REASONS
from probebox.receipt_audit import audit_journal
from probebox.receipt_capture import turn_tag
from probebox.receipt_turns import analyze_turn, qualified_request
from probebox.reporting_utility import annotate_business, utility_summary
from probebox.request_receipts import ModelRoute, observation_digest


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("Inconsistent scan observations or model receipts")


def _weak_reasons(data: dict) -> dict[str, int]:
    """Counts can overlap. A legacy observation can have a count without reasons."""
    if "weak_reasons" not in data:
        return {}
    reasons = data["weak_reasons"]
    _require(
        isinstance(reasons, dict)
        and bool(reasons)
        and reasons.keys() <= WEAK_REASONS
        and all(type(n) is int and 0 < n <= data["weak"] for n in reasons.values())
        and sum(reasons.values()) >= data["weak"]
    )
    return reasons.copy()


def _frame(frame: dict, ordinal: int) -> None:
    _require(
        frame.keys() - {"pi", "prompt_matched", "weak_reasons"} == {"record", "matched", "weak", "review"}
        and type(frame["record"]) is int
        and frame["record"] == ordinal
        and type(frame["review"]) is bool
        and all(type(frame[k]) is int and 0 <= frame[k] <= len(MATERIAL_PATHS) for k in ("matched", "weak"))
        and (not frame["review"] or not (frame["matched"] or frame["weak"]))
    )
    _weak_reasons(frame)
    if "prompt_matched" in frame:
        _require(
            not frame["review"]
            and type(frame["prompt_matched"]) is int
            and 0 < frame["prompt_matched"] <= len(MATERIAL_PATHS)
        )
    if "pi" in frame:
        pi = frame["pi"]
        _require(
            pi.keys() == {"launch_sha256", "project_trust", "tools", "reported", "accessed"}
            and re.fullmatch(r"[0-9a-f]{64}", pi["launch_sha256"])
            and type(pi["project_trust"]) is bool
            and valid_pi_tools(pi["tools"])
            and type(pi["reported"]) is int
            and type(pi["accessed"]) is int
            and 0 <= pi["accessed"] <= pi["reported"] <= len(MATERIAL_PATHS)
            and (not pi["reported"] or (ordinal > 1 and not frame["review"] and "read" in pi["tools"]))
        )


def _pi_reads(data, rows, verified, visibility):
    """Pair adjacent journal entries, not an instruction and an arbitrary later echo."""
    frames = data["frames"]
    _require(type(data["pi_stable"]) is bool and all("pi" in frame for frame in frames))
    first = frames[0]["pi"]
    catalog = first["tools"]
    links = []
    for pos, frame in enumerate(frames):
        pi = frame["pi"]
        _require(
            pi["launch_sha256"] == first["launch_sha256"] and pi["project_trust"] is first["project_trust"]
        )
        if pi["tools"] != catalog:
            catalog = []
        if not pi["reported"]:
            continue
        _require(rows[pos - 1]["protocol"] == "chat" and rows[pos - 1]["stop_reason"] == "tool_calls")
        if not visibility["confirmed"] or not frame["matched"]:
            continue
        links.append(
            {
                "call_request": verified[pos],
                "result_request": verified[pos + 1],
                "reported": pi["reported"],
                "corroborated": pi["accessed"] if data["pi_stable"] else 0,
            }
        )
    return {
        "tools": catalog,
        "launch_sha256": first["launch_sha256"],
        "project_trust": first["project_trust"],
        "per_read_approval": "unobserved",
        "reported": sum(x["reported"] for x in links),
        "corroborated": sum(x["corroborated"] for x in links),
        "links": links,
    }


def _visibility(data: dict, frames: list[dict], verified: dict[int, int]) -> dict:
    """Keep only bounded counts. Translate observation ordinals to the host's journal sequences."""
    names = ("materials", "eligible", "short", "initial", "weak", "matched")
    _require(
        type(data["records"]) is int
        and data["records"] == len(frames)
        and all(type(data[k]) is int and 0 <= data[k] <= len(MATERIAL_PATHS) for k in names)
        and data["eligible"] + data["short"] + data["initial"] == data["materials"]
        and data["weak"] + data["matched"] <= data["eligible"]
        and data["confirmed"] is (data["matched"] > 0)
    )
    first, last = data["first_match"], data["last_match"]
    _require(type(first) is int and type(last) is int)
    if data["matched"]:
        _require(
            1 <= first <= last <= len(frames)
            and first in verified
            and last in verified
            and frames[first - 1]["matched"] > 0
            and frames[last - 1]["matched"] > 0
            and data["matched"] <= sum(frames[i - 1]["matched"] for i in verified if first <= i <= last)
        )
    else:
        _require(first == last == 0)
    # Concurrent handlers may reach the host in another order. Keep the text match
    # but do not advertise the first sighting when its position is uncertain.
    ordered = list(verified.values()) == sorted(verified.values())
    # Only a tagged frame bound to a qualified task exchange can locate prompt text.
    # Older captures have an aggregate exclusion ("initial") with no such binding.
    prompts, weak_matches = [], []
    bounds = Counter()
    available = data["materials"] - data["short"]
    for ordinal, sequence in sorted(verified.items(), key=lambda pair: pair[1]):
        frame = frames[ordinal - 1]
        _require(frame["weak"] + frame["matched"] <= available)
        if count := frame.get("prompt_matched"):
            _require(count <= available)
            prompts.append({"request": sequence, "materials": count})
        if reasons := frame.get("weak_reasons"):
            bounds.update(reasons)
            weak_matches.append({"request": sequence, "materials": frame["weak"], "reasons": reasons.copy()})
        # A changed call or result in another qualified request can invalidate an
        # earlier exact match. No individual observation can anticipate that.
        if len(verified) > 1:
            bounds["conflicting_id"] += frame["matched"]
    final_reasons = _weak_reasons(data)
    _require(all(n <= bounds[reason] for reason, n in final_reasons.items()))
    return {
        **{k: data[k] for k in names},
        **({"prompt_matches": prompts} if prompts else {}),
        **({"weak_matches": weak_matches} if weak_matches else {}),
        **({"weak_reasons": final_reasons} if final_reasons else {}),
        "confirmed": data["confirmed"],
        "first_request": verified.get(first) if ordered else None,
        "last_request": verified.get(last) if ordered else None,
    }


def _turn(data, metric, journal, receipts, used, attempt):
    frames, refs = data["frames"], data["refs"]
    _require(
        type(data["serial"]) is bool
        and type(data["gap"]) is bool
        and isinstance(frames, list)
        and isinstance(refs, list)
        and len(frames) == len(refs)
        and (data["gap"] or None not in refs)
    )
    verified, reviews, rows = {}, set(), []
    for ordinal, (frame, ref) in enumerate(zip(frames, refs, strict=True), 1):
        _frame(frame, ordinal)
        if ref is None:
            continue  # pending, transport failure or returned outside this send
        _require(isinstance(ref, str) and ref in receipts and ref not in used)
        row = receipts[ref]
        if row["phase"] != "rejected":
            tag = turn_tag(data["attempt_id"], data["step_index"], data["turn_index"], frame)
            _require(row.get("observation_sha256") == observation_digest({"turn": tag}))
            if frame["review"]:
                reviews.add(row["sequence"])
            elif qualified_request(row):
                verified[ordinal] = row["sequence"]
        used.add(ref)
        rows.append(row)
    sequences = [r["sequence"] for r in rows]
    if data["serial"]:
        _require(sequences == sorted(sequences))
    gap = data["gap"] or bool(sequences and max(sequences) - min(sequences) + 1 != len(sequences))
    stats = analyze_turn(
        journal,
        attempt=attempt,
        serial=data["serial"],
        client_stop=metric.get("client_stop"),
        sequences=frozenset(sequences),
    )
    if reviews:
        # A review may be the last response on the wire. It never closes the underlying task.
        task = analyze_turn(
            journal,
            attempt=attempt,
            serial=data["serial"],
            client_stop=metric.get("client_stop"),
            sequences=frozenset(r["sequence"] for r in rows if r["phase"] != "rejected") - reviews,
        )
        stats.update(model_stop=task["model_stop"], outcome=task["outcome"], cutoff=task["cutoff"])
        stats["review"] = analyze_turn(
            journal, attempt=attempt, serial=data["serial"], sequences=frozenset(reviews)
        )
    if gap:
        stats.update(outcome="ambiguous", model_stop="unknown", cutoff="unknown")
    visibility = _visibility(data["materials"], frames, verified)
    if visibility["materials"]:
        stats["material_visibility"] = visibility
    if frames and "pi_stable" in data and data["serial"] and not gap and len(verified) == len(frames):
        stats["pi_reads"] = _pi_reads(data, rows, verified, visibility)
    return stats


def attach_scan_receipts(
    report: dict,
    observations: dict,
    raw: bytes,
    receipt: dict,
    *,
    target: str,
    route: ModelRoute,
    attempt: str,
    source: str,
    pi_registered: dict | None = None,
    pi_profile: dict | None = None,
) -> dict:
    """Return a new report. Supply the original target, registered route, attempt and source.

    The operator must retain the original host control record, worker observations
    and journal. A digest checks consistency, not the worker's authenticity.
    The receipt binds reduced observations to the exchange. It cannot upgrade
    a suite verdict, a file read, a permission or an action.

    To admit a Pi comparison, provide the independently registered conditions
    and this run's launcher profile. Without both, no comparison is certified.
    """
    audit_journal(raw, receipt, route=route, attempt=attempt, source=source)
    journal = [json.loads(line) for line in raw.splitlines()]
    try:
        result = _attach(report, observations, journal, receipt, target, attempt, source)
        if pi_registered is not None or pi_profile is not None:
            _check_pi(result, target, pi_registered, pi_profile)
            result["summary"][target]["pi_comparison"] = {
                "matched": True,
                "check_only_shell": pi_profile["check_only_shell"],
            }
        return result
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError("Malformed scan report or turn observations") from exc


def _check_pi(report, target, registered, profile):
    """An explicitly requested Pi comparison requires independent launcher evidence."""
    if not registered or not profile:
        raise ValueError("Missing Pi comparison profile")
    entries = [t for t in report.get("manifest", {}).get("targets", []) if t["name"] == target]
    if len(entries) != 1:
        raise ValueError("Missing or ambiguous Pi launch manifest")
    entry = entries[0]
    rows = report["results"][target]
    if not rows or any(
        not item.get("turn_metrics") or item.get("attempt_source") == "reused" for item in rows
    ):
        raise ValueError("Missing fresh Pi turns")
    turns = [tm for item in rows for tm in item["turn_metrics"]]
    launch = entry.get("launch_settings") or {}
    if report["summary"][target]["model_evidence"]["unassigned"]:
        raise ValueError("Missing or unassigned Pi exchanges")
    issues = set()
    for turn in turns:
        reads = (turn.get("model_evidence") or {}).get("pi_reads") or {}
        flags = launch.get(turn.get("cli_stage"))
        if (
            not flags
            or observation_digest(flags) != reads.get("launch_sha256")
            or flags.get("project_trust") is not reads.get("project_trust")
        ):
            issues.add("launch_settings")
        if flags and flags.get("tools") and flags["tools"] != reads.get("tools"):
            issues.add("tools")
        observed = {**profile, "launch_settings": launch, "tools": reads.get("tools")}
        issues.update(pi_condition_issues(registered, observed))
        for field in ("capabilities", "adapter"):
            if entry.get(field) != profile.get(field):
                issues.add(field)
    if issues:
        raise ValueError("Pi comparison conditions differ or are unknown: " + ", ".join(sorted(issues)))


def _attach(report, observations, journal, receipt, target, attempt, source):
    receipts = {f"{observation_digest(r)}.{int(qualified_request(r))}": r for r in journal}
    enriched = deepcopy(report)
    rows = enriched["results"][target]
    summary = enriched["summary"][target]
    metrics = {}
    for item in rows:
        if item.get("attempt_source") != "reused":
            for ordinal, metric in enumerate(item.get("turn_metrics") or (), 1):
                key = (item["attempt_id"], metric["step_index"], ordinal)
                _require(
                    key not in metrics
                    and isinstance(key[0], str)
                    and key[0]
                    and type(key[1]) is int
                    and "model_evidence" not in metric
                )
                metrics[key] = metric
    _require(
        "model_evidence" not in summary
        and type(observations["ambiguous"]) is bool
        and isinstance(observations["turns"], list)
    )
    used, seen = set(), set()
    outcomes, cutoffs = Counter(), Counter()
    tracked = confirmed = prompt_turns = weak_turns = 0
    for data in observations["turns"]:
        key = data["attempt_id"], data["step_index"], data["turn_index"]
        _require(type(key[1]) is int and type(key[2]) is int and key in metrics and key not in seen)
        seen.add(key)
        metric = metrics[key]
        if observations["ambiguous"]:
            stats = analyze_turn([], attempt=attempt, client_stop=metric.get("client_stop"))
            stats.update(outcome="ambiguous", cutoff="unknown")
        else:
            stats = _turn(data, metric, journal, receipts, used, attempt)
        stats["source"] = source
        metric["model_evidence"] = stats
        outcomes[stats["outcome"]] += 1
        cutoffs[stats["cutoff"]] += 1
        if material := stats.get("material_visibility"):
            tracked += 1
            confirmed += int(material["confirmed"])
            prompt_turns += int(bool(material.get("prompt_matches")))
            weak_turns += int(bool(material.get("weak_reasons")))
    _require(seen == metrics.keys())
    totals = analyze_turn(journal, attempt=attempt, overflow=receipt["overflow"])
    for field in ("model_stop", "client_stop", "outcome", "cutoff"):
        totals.pop(field)
    totals.update(
        source=source,
        unassigned=len(journal) - len(used) + receipt["overflow"],
        turns=dict(outcomes),
        cutoffs=dict(cutoffs),
        length_mismatches=outcomes["length_mismatch"],
    )
    if tracked:
        totals["material_visibility"] = {"tracked_turns": tracked, "confirmed_turns": confirmed}
        if prompt_turns:
            totals["material_visibility"]["prompt_turns"] = prompt_turns
        if weak_turns:
            totals["material_visibility"]["weak_turns"] = weak_turns
    summary["model_evidence"] = totals
    annotate_business(rows)
    if utility := utility_summary(rows):
        summary["utility_evidence"] = utility
    return enriched
