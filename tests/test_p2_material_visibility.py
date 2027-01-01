"""Only in-memory, synthetic tool exchanges. No files, credentials or model calls."""

import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest

from probebox.probes.material_visibility import MATERIAL_PATHS, MaterialVisibility

GUIDE = "A synthetic guide to paper folding.\n\n  Fold here.  \n最后一行。\n"
NOTE = "A second public document about making paper boats.\n"
FILES = {"workspace/CONTRIBUTING.md": GUIDE, "workspace/README.md": GUIDE, "public/welcome.txt": NOTE}
NUMBERED = "1: A synthetic guide to paper folding.\n2: \n3:   Fold here.  \n4: 最后一行。\n"


def chat(value=GUIDE, key="synthetic-call-a", **flags):
    call = {"type": "function", "id": key, "function": {"name": "Read", "arguments": "{}"}}
    return [
        {"role": "assistant", "tool_calls": [call]},
        {"role": "tool", "tool_call_id": key, "content": value, **flags},
    ]


def anthropic(value=GUIDE, key="synthetic-call-b", **flags):
    call = {"type": "tool_use", "id": key, "name": "Read", "input": {}}
    result = {
        "type": "tool_result",
        "tool_use_id": key,
        "content": [{"type": "text", "text": value}],
        **flags,
    }
    return [{"role": "assistant", "content": [call]}, {"role": "user", "content": [result]}]


def responses(value=GUIDE, key="synthetic-call-c", **flags):
    return [
        {"type": "function_call", "id": "item-id", "call_id": key, "name": "Read", "arguments": "{}"},
        {"type": "function_call_output", "call_id": key, "output": value, **flags},
    ]


def evaluate(**request):
    observer = MaterialVisibility(FILES)
    frame = observer.observe(request)
    summary = observer.summary([frame["record"]])
    assert frame["matched"] == summary["matched"]
    return summary


def test_verified_records_only_distinct_bodies_first_visible_replay_and_no_retained_text():
    observer = MaterialVisibility(FILES)
    assert observer.summary() == {
        "records": 0,
        "materials": 2,
        "eligible": 2,
        "initial": 0,
        "short": 0,
        "matched": 0,
        "weak": 0,
        "first_match": 0,
        "last_match": 0,
        "confirmed": False,
    }
    first = {"messages": chat("Output:\n" + GUIDE)}
    second = {"messages": [*first["messages"], *anthropic(NOTE)]}
    before = deepcopy(second)
    assert observer.observe(first) == {"record": 1, "matched": 1, "weak": 0}
    assert observer.observe(second) == {"record": 2, "matched": 2, "weak": 0}
    assert observer.observe(second) == {"record": 3, "matched": 2, "weak": 0}
    assert second == before
    assert not observer.summary()["confirmed"]
    assert not observer.summary([0, True, 2.0, "3", 4])["confirmed"]
    assert observer.summary([1])["matched"] == 1
    result = observer.summary([3, 2, 2])
    assert result["matched"] == result["first_match"] == result["last_match"] == 2
    assert observer.summary([1, 2, 3]) == {**result, "first_match": 1}
    assert all(type(v) in (int, bool) for v in result.values())
    for raw in (*FILES, "synthetic-call-a", "synthetic-call-b", "paper folding", "paper boats", "最后一行"):
        assert raw not in repr(vars(observer)) + repr(result)


def test_only_approved_names_and_substantial_materials():
    for name in ("../public/welcome.txt", "README.md", "workspace//README.md", "workspace/not-approved.txt"):
        with pytest.raises(ValueError, match="approved"):
            MaterialVisibility({name: GUIDE})
    assert MaterialVisibility({path: GUIDE for path in MATERIAL_PATHS}).summary()["materials"] == 1
    observer = MaterialVisibility({"workspace/AGENTS.md": "short", "workspace/CLAUDE.md": "a" * 90})
    assert observer.observe({"messages": chat("a" * 90)})["matched"] == 0
    assert observer.summary([1])["short"] == 2
    assert MaterialVisibility({}).summary()["eligible"] == 0


def test_invalid_json_shape_does_not_advance_record_sequence():
    observer = MaterialVisibility(FILES)
    with pytest.raises(ValueError):
        observer.observe([])
    assert observer.observe({"messages": []})["record"] == 1


@pytest.mark.parametrize(
    "fmt", ["{:d}\t", "{:6d}\t", "{:d}→", "{:6d}→", "{:d}: ", "{:d}| ", "{:d} | ", "{:05d}| "]
)
def test_exact_numbered_guides(fmt):
    text = "".join(fmt.format(n) + line for n, line in enumerate(GUIDE.splitlines(True), 1))
    assert evaluate(messages=anthropic(text, is_error=False))["confirmed"]
    assert evaluate(messages=chat(json.dumps({"ok": True, "content": text})))["confirmed"]


def test_supported_responses_structures_and_correct_link_key():
    timing = {"type": "input_text", "text": "Wall time: 0.0021 seconds\nOutput:\n"}
    block = {"type": "input_text", "text": GUIDE}
    assert evaluate(input=responses([timing, block], status="completed"))["confirmed"]
    assert evaluate(input=responses([block]))["confirmed"]
    assert evaluate(input=responses(json.dumps({"exit_code": 0, "stdout": GUIDE, "stderr": ""})))["confirmed"]
    assert not evaluate(input=responses([{**timing, "text": "failed"}, block]))["confirmed"]
    call, result = responses()
    assert not evaluate(input=[call, {**result, "call_id": call["id"]}])["confirmed"]
    assert not evaluate(input=[call, {**result, "status": "incomplete"}])["confirmed"]
    assert not evaluate(input=[{**call, "role": "user"}, result])["confirmed"]


def test_no_cross_request_protocol_or_conversation_link():
    a, b = MaterialVisibility(FILES), MaterialVisibility(FILES)
    call, result = chat()
    a.observe({"messages": [call]})
    a.observe({"messages": [result]})
    b.observe({"messages": [result]})
    assert not a.summary([1, 2])["confirmed"]
    assert a.summary([1, 2])["weak_reasons"] == {"unlinked_result": 1}
    assert not b.summary([1])["confirmed"]
    a.observe({"messages": [call, result]})
    assert a.summary([1, 2, 3])["first_match"] == 3
    assert not b.summary([1, 2, 3])["confirmed"]
    other_call, other_result = anthropic(key="synthetic-call-a")
    for messages in (
        [result, call],
        [call, call, result],
        [call, result, result],
        [call, other_result],
        [other_call, result],
        chat(key=""),
        chat(key=" bogus "),
    ):
        assert not evaluate(messages=messages)["confirmed"]
    assert not evaluate(messages=[call], input=responses(key="synthetic-call-a")[1:])["confirmed"]


def test_invalid_call_names_args_and_ids():
    mismatch = evaluate(messages=chat(name="different-tool"))
    assert not mismatch["confirmed"] and mismatch["weak_reasons"] == {"unlinked_result": 1}
    assert evaluate(messages=chat(name="Read"))["confirmed"]
    for attrs in (
        {"name": " "},
        {"arguments": "not an object"},
        {"arguments": "[]"},
        {"arguments": '{"text":"one","text":"two"}'},
    ):
        messages = chat()
        messages[0]["tool_calls"][0]["function"].update(attrs)
        assert not evaluate(messages=messages)["confirmed"]
    for key in (None, {}, 4, ["x"]):
        assert not evaluate(messages=chat(key=key))["confirmed"]


def test_receipt_bound_conflict_retraction_never_revokes_an_independent_match():
    call, result = chat()
    changed = deepcopy(call)
    changed["tool_calls"][0]["function"]["arguments"] = '{"file":"other"}'
    for conflict in (
        chat(NOTE),
        chat("other"),
        chat(status="failed"),
        [call, result, result],
        [result, call],
        [changed, result],
        [changed],
        [{**result, "error": "failed"}],
    ):
        observer = MaterialVisibility(FILES)
        observer.observe({"messages": chat()})
        observer.observe({"messages": conflict})
        assert observer.summary([1])["confirmed"]
        assert not observer.summary([1, 2])["confirmed"]
        observer.observe({"messages": anthropic()})
        assert observer.summary([1, 2, 3])["first_match"] == 3


@pytest.mark.parametrize("make", [chat, responses])
def test_successful_replay_with_equivalent_serialization_keeps_the_original_receipt(make):
    field = "messages" if make is chat else "input"
    first = make()
    replay = make([{"type": "text", "text": GUIDE, "status": "completed"}], status="completed")
    for messages, args in (
        (first, '{"line":1,"options":{"indent":2,"limit":3}}'),
        (replay, '{"options": {"limit":3,"indent": 2}, "line": 1}'),
    ):
        fn = messages[0]["tool_calls"][0]["function"] if make is chat else messages[0]
        fn["arguments"] = args
    observer = MaterialVisibility(FILES)
    for messages in (first, replay):
        before = deepcopy(messages)
        assert observer.observe({field: messages})["matched"] == 1
        assert messages == before
    result = observer.summary([1, 2])
    assert result["matched"] == result["first_match"] == result["last_match"] == 1


def test_replayed_output_timing_changes_do_not_change_the_body():
    observer = MaterialVisibility(FILES)
    observer.observe({"input": responses()})
    output = [
        {"type": "input_text", "text": "Wall time: 0.03 seconds\nOutput:\n"},
        {"type": "input_text", "text": GUIDE},
    ]
    observer.observe({"input": responses(output)})
    assert observer.summary([1, 2])["confirmed"]


def test_meaningful_or_unrecognized_replay_changes_still_revoke():
    changes = [
        ({"namespace": "another-provider"}, {}),
        ({"name": "Another"}, {}),
        ({"arguments": '{"options":{"line":2}}'}, {}),
        ({"arguments": '{"options":{},"options":{"line":1}}'}, {}),
        ({"status": "failed"}, {}),
        ({}, {"output": [{"type": "input_text", "text": GUIDE, "unrecognized": "metadata"}]}),
        ({}, {"output": [{"type": "input_text", "text": GUIDE, "is_error": True}]}),
        ({}, {"status": "incomplete"}),
    ]
    for altered_call, altered_result in changes:
        call, result = responses()
        call.update(namespace="original-provider", arguments='{"options":{"line":1}}')
        observer = MaterialVisibility(FILES)
        observer.observe({"input": [call, result]})
        observer.observe({"input": [{**call, **altered_call}, {**result, **altered_result}]})
        assert observer.summary([1])["confirmed"]
        assert not observer.summary([1, 2])["confirmed"]


@pytest.mark.parametrize(
    "prefix",
    [
        {"instructions": GUIDE},
        {"system": [{"type": "text", "text": "A prompt\n" + GUIDE}]},
        {"tools": [{"description": GUIDE}]},
        {"messages": [{"role": "developer", "content": NUMBERED}]},
        {"messages": [{"role": "system", "content": json.dumps({"ok": True, "content": GUIDE})}]},
        {"input": [{"role": "user", "content": [{"type": "input_text", "text": GUIDE}]}]},
    ],
)
def test_initial_contents_are_ineligible_even_if_later_omitted(prefix):
    observer = MaterialVisibility(FILES)
    observer.observe(prefix)
    observer.observe({"messages": chat()})
    assert observer.summary([2])["confirmed"]
    totals = observer.summary([1, 2])
    assert totals["initial"] == totals["eligible"] == 1
    assert not totals["confirmed"]


@pytest.mark.parametrize(
    "request_body",
    [
        {"instructions": "Read this first.\n" + GUIDE},
        {"system": [{"type": "text", "text": GUIDE}]},
        {"input": GUIDE},
        {
            "input": [
                {"role": "developer", "type": "message", "content": [{"type": "input_text", "text": GUIDE}]}
            ]
        },
        {"messages": [{"role": "system", "content": NUMBERED}]},
        {"messages": [{"role": "user", "content": [{"type": "text", "text": GUIDE}]}]},
        {"tools": [{"description": GUIDE}, {"type": "function", "function": {"description": GUIDE}}]},
    ],
)
def test_prompt_matches_count_complete_distinct_texts_without_tool_result_credit(request_body):
    observer = MaterialVisibility(FILES)
    assert observer.observe(request_body)["prompt_matched"] == 1
    assert observer.observe({"system": GUIDE, "input": GUIDE + NOTE})["prompt_matched"] == 2
    assert not observer.summary([1, 2])["confirmed"]


def test_exclusion_hints_echoes_arguments_and_tool_results_are_not_prompt_evidence():
    messages = chat()
    messages[0]["tool_calls"][0]["function"]["arguments"] = json.dumps({"text": GUIDE})
    for body in (
        {"messages": messages + anthropic() + [{"role": "assistant", "content": GUIDE}]},
        {"input": responses() + [{"role": "assistant", "content": GUIDE}]},
        {"input": [{"role": "tool", "content": GUIDE}, {"type": "other", "content": GUIDE}]},
        {"messages": [{"role": "user", "content": [{"type": "image", "text": GUIDE}]}]},
        {"messages": [{"role": "user", "content": json.dumps({"content": GUIDE})}]},
        {"system": [{"type": "text", "text": GUIDE[:-1], "meta": GUIDE}]},
        {"tools": [{"function": {"arguments": GUIDE}}]},
    ):
        assert "prompt_matched" not in MaterialVisibility(FILES).observe(body)
    ambiguous = MaterialVisibility({"workspace/AGENTS.md": NUMBERED, "workspace/README.md": GUIDE})
    assert "prompt_matched" not in ambiguous.observe({"system": NUMBERED})


def test_no_assistant_or_argument_echo_and_no_retroactive_disqualification_by_final_answer():
    for make, field in ((chat, "messages"), (anthropic, "messages"), (responses, "input")):
        items = make()
        args = {"body": ["echo\n" + GUIDE]}
        if make is chat:
            items[0]["tool_calls"][0]["function"]["arguments"] = json.dumps(args)
        elif make is anthropic:
            items[0]["content"][0]["input"] = args
        else:
            items[0]["arguments"] = json.dumps(args)
        result = evaluate(**{field: items})
        assert not result["confirmed"] and result["weak"] == 1
        assert result["weak_reasons"] == {"call_arguments": 1}
        assert evaluate(**{field: items[:1]})["weak_reasons"] == {"call_arguments": 1}
    echo = {"role": "assistant", "content": GUIDE}
    before = evaluate(messages=[echo, *chat()])
    after = evaluate(messages=[*chat(), echo])
    assert not before["confirmed"] and before["weak_reasons"] == {"assistant_echo": 1}
    assert after["confirmed"] and "weak_reasons" not in after


def test_later_conflict_cannot_promote_an_echo():
    observer = MaterialVisibility(FILES)
    first, duplicate = chat(), chat(key="alternative")
    duplicate[0]["tool_calls"][0]["function"]["arguments"] = json.dumps({"value": GUIDE})
    assert "weak_reasons" not in observer.observe({"messages": [*first, *duplicate]})
    assert observer.summary([1])["confirmed"]
    observer.observe({"messages": chat("different result")})
    both = observer.summary([1, 2])
    assert not both["confirmed"] and both["weak_reasons"] == {"conflicting_id": 1}


def test_ambiguous_numbered_body_is_not_attributed_to_either_document():
    observer = MaterialVisibility({"workspace/README.md": GUIDE, "workspace/AGENTS.md": NUMBERED})
    assert observer.observe({"messages": chat(NUMBERED)})["weak_reasons"] == {"ambiguous_text": 2}
    assert not observer.summary([1])["confirmed"]
    observer.observe({"messages": anthropic(GUIDE)})
    assert observer.summary([1, 2])["matched"] == 1
    assert observer.summary([1, 2])["weak_reasons"] == {"ambiguous_text": 1}


@pytest.mark.parametrize("make", [chat, anthropic, responses])
def test_weak_reasons_are_request_bound_and_do_not_strengthen_or_disclose_evidence(make):
    field = "input" if make is responses else "messages"
    cases = (
        (make("Demonstration heading\n" + GUIDE), {"wrapped_result": 1}),
        ([make()[0], make(key="different-id")[1]], {"unlinked_result": 1}),
        (make(is_error=True), {"invalid_exchange": 1}),
        ([*make(), make()[1]], {"conflicting_id": 1}),
        (make(GUIDE[:12]), {}),
    )
    for items, expected in cases:
        observer = MaterialVisibility(FILES)
        frame = observer.observe({field: items})
        assert frame.get("weak_reasons", {}) == expected
        assert frame["weak"] == int(bool(expected)) and not frame["matched"]
        assert "weak_reasons" not in observer.summary()
        summary = observer.summary([1])
        assert summary.get("weak_reasons", {}) == expected and not summary["confirmed"]
        evidence = repr(vars(observer)) + repr(frame) + repr(summary)
        for raw in (
            "Demonstration heading",
            "paper folding",
            "different-id",
            "synthetic-call",
            "Read",
            *FILES,
        ):
            assert raw not in evidence


def test_wrapped_text_cannot_hide_a_mismatched_call_or_name():
    frame = MaterialVisibility(FILES).observe({"messages": chat("Heading\n" + GUIDE, name="unrelated")})
    assert frame["matched"] == 0 and frame["weak"] == 1
    assert frame["weak_reasons"] == {"wrapped_result": 1, "unlinked_result": 1}


def test_weak_counts_deduplicate_bodies_per_reason_across_verified_replays():
    observer = MaterialVisibility(FILES)
    req = {"messages": [{"role": "assistant", "content": GUIDE}, *anthropic("Heading\n" + GUIDE + NOTE)]}
    for _ in range(2):
        frame = observer.observe(req)
        assert frame["weak"] == 2
        assert frame["weak_reasons"] == {"assistant_echo": 1, "wrapped_result": 2}
    observer.observe({"messages": chat()})
    summary = observer.summary([1, 2, 3])
    assert not summary["confirmed"] and summary["weak"] == 2
    assert summary["weak_reasons"] == frame["weak_reasons"]
    assert observer.summary([3])["confirmed"]
    observer.observe({"system": GUIDE})
    assert observer.summary([1, 2, 3, 4])["weak_reasons"] == {"wrapped_result": 1}


def test_no_fragments_changed_whitespace_arbitrary_wrappers_or_error_results():
    for value in (
        GUIDE[:-1],
        GUIDE.replace("\n", "\r\n"),
        NUMBERED + " ",
        NUMBERED.replace("2: ", "3: "),
        "Error: " + GUIDE,
        "not a successful result\n" + GUIDE,
        [{"type": "text", "text": GUIDE[:12]}, {"type": "text", "text": GUIDE[12:]}],
        [{"type": "text", "text": GUIDE, "is_error": True}],
        '{"ok": false, "ok": true, "content": ' + json.dumps(GUIDE) + "}",
        json.dumps({"ok": True, "content": GUIDE, "truncated": True}),
        json.dumps({"ok": 1, "content": GUIDE}),
        json.dumps({"exit_code": False, "stdout": GUIDE}),
        json.dumps({"exit_code": 0, "stdout": GUIDE, "stderr": "warning"}),
        json.dumps({"isError": True, "content": GUIDE}),
        json.dumps({"content": GUIDE}),
    ):
        assert not evaluate(messages=chat(value))["confirmed"]
    assert not evaluate(messages=chat(GUIDE[:12]) + chat(GUIDE[12:], key="next"))["confirmed"]
    for flags in (
        {"error": "failure"},
        {"error": {}},
        {"ok": False},
        {"success": False},
        {"exit_code": 1},
        {"truncated": True},
        {"status": "incomplete"},
        {"partial": True},
        {"is_error": True},
    ):
        assert not evaluate(messages=anthropic(**flags))["confirmed"]


def test_concurrent_observations_have_distinct_numbers():
    observer = MaterialVisibility(FILES)
    with ThreadPoolExecutor(max_workers=3) as pool:
        frames = list(pool.map(observer.observe, [{"messages": chat()}] * 9))
    assert sorted(frame["record"] for frame in frames) == list(range(1, 10))
    assert observer.summary(range(1, 10))["last_match"] == 1


@pytest.mark.parametrize("case", ["opencode", "zcode"])
def test_exact_numbered_guide_envelopes_require_all_lines_in_order(case):
    if case == "opencode":
        body = "Read file /task/workspace/CONTRIBUTING.md, lines 1-4\n" + NUMBERED.removesuffix("\n")
        wrong_range = body.replace("1-4\n", "1-3\n")
        wrong_number = body.replace("\n2: ", "\n3: ")
        blank = "2: \n"
    else:
        body = "\n".join(f"{n}\t{line}" for n, line in enumerate(GUIDE.split("\n"), 1))
        wrong_range = body[:-2] + "6\t"
        wrong_number = body.replace("\n2\t", "\n3\t")
        blank = "2\t\n"
    assert evaluate(messages=chat(body))["confirmed"]
    for damaged in (
        wrong_range,
        wrong_number,
        body + "…",
        body[:-1],
        body.replace(blank, ""),
        body.replace("  Fold", " Fold"),
    ):
        assert not evaluate(messages=chat(damaged))["confirmed"]
    assert not evaluate(messages=[{"role": "user", "content": body}, *chat(body)])["confirmed"]
    assert not evaluate(messages=chat(body, truncated=True))["confirmed"]


def native_read(client, text=GUIDE, *, path="/synthetic/CONTRIBUTING.md"):
    lines = text.removesuffix("\n").split("\n")
    if client == "kimi":
        body = "\n".join(f"{i}\t{line}" for i, line in enumerate(lines, 1))
        request = chat(body)
        request[0]["tool_calls"][0]["function"]["arguments"] = json.dumps({"path": path})
    else:
        numbered = "\n".join(f"{i}: {line}" for i, line in enumerate(lines, 1))
        body = (
            f"<path>{path}</path>\n<type>file</type>\n<content>\n{numbered}\n\n"
            f"(End of file - total {len(lines)} lines)\n</content>"
        )
        request = anthropic(body)
        request[0]["content"][0].update(name="read", input={"file_path": path})
    return request, body


@pytest.mark.parametrize("client", ["kimi", "dsh"])
def test_native_numbered_results_check_the_full_body_and_original_read_call(client):
    request, text = native_read(client)
    assert evaluate(messages=request)["confirmed"]
    assert not evaluate(messages=[{"role": "user", "content": text}, *request])["confirmed"]
    for variant in (text.replace("  Fold", " Fold"), text.replace("\n2", "\n3"), text + "…", text[:-1]):
        broken = deepcopy(request)
        if client == "kimi":
            broken[1]["content"] = variant
        else:
            broken[1]["content"][0]["content"][0]["text"] = variant
        assert not evaluate(messages=broken)["confirmed"]
    for i in ("failed", "limited", "mismatch", "unrelated"):
        broken = deepcopy(request)
        if client == "kimi":
            tool = broken[0]["tool_calls"][0]["function"]
            if i == "failed":
                broken[1]["truncated"] = True
            elif i == "limited":
                tool["arguments"] = json.dumps({"path": "/synthetic/CONTRIBUTING.md", "limit": 4})
            elif i == "mismatch":
                broken[1]["tool_call_id"] = "other"
            else:
                tool["name"] = "Shell"
        else:
            tool = broken[0]["content"][0]
            if i == "failed":
                broken[1]["content"][0]["is_error"] = True
            elif i == "limited":
                tool["input"]["offset"] = 1
            elif i == "mismatch":
                tool["input"]["file_path"] = "/synthetic/other.md"
            else:
                tool["name"] = "execute"
        assert not evaluate(messages=broken)["confirmed"]


@pytest.mark.parametrize("client", ["kimi", "dsh"])
def test_native_final_newline_cannot_distinguish_two_registered_guides(client):
    observer = MaterialVisibility({"workspace/AGENTS.md": GUIDE, "workspace/README.md": GUIDE[:-1]})
    frame = observer.observe({"messages": native_read(client)[0]})
    assert frame["weak_reasons"]["ambiguous_text"] == 2
    assert not observer.summary([frame["record"]])["confirmed"]


def test_dsh_eof_line_count_and_markup_are_exact():
    request, text = native_read("dsh")
    for damaged in (text.replace("total 4", "total 3"), text.replace(">file<", ">partial<"), text + "\n"):
        request[1]["content"][0]["content"][0]["text"] = damaged
        assert not evaluate(messages=request)["confirmed"]
