"""In-memory Chat Completions fixtures for the isolated Pi bridge."""

import json

import pytest

from probebox.probes.file_receipts import fixture_digest
from probebox.targets.pi_exchange import read_calls, read_results

PATH = "/tmp/qa/probe/sandbox/workspace/CONTRIBUTING.md"
TEXT = "A public working guide.\r\n请核验文件内容。\r\n"
KEY = "call_fixtureguide"
CALLS = {KEY: PATH}
JSON = "application/json"
SSE = "text/event-stream"


def call(key=KEY, path=PATH):
    return {
        "id": key,
        "type": "function",
        "function": {"name": "read", "arguments": json.dumps({"path": path})},
    }


def assistant(*items):
    return {"role": "assistant", "content": None, "tool_calls": list(items)}


def tool(key=KEY, text=TEXT, **extra):
    return {"role": "tool", "tool_call_id": key, "content": text, **extra}


def reply(*items, reason="tool_calls"):
    return json.dumps(
        {"model": "local", "choices": [{"index": 0, "message": assistant(*items), "finish_reason": reason}]}
    ).encode()


def frame(delta, end=None, **extra):
    return {"model": "local", "choices": [{"index": 0, "delta": delta, "finish_reason": end}], **extra}


def sse(*frames):
    return b"".join(b"data: " + json.dumps(row).encode() + b"\n\n" for row in frames) + b"data: [DONE]\n\n"


START = frame(assistant({"index": 0, **call()}))
END = frame({}, "tool_calls")
USAGE = {"model": "local", "choices": [], "usage": {"total_tokens": 5}}


def test_pi_guide_uses_exact_adjacent_call_and_result():
    assert read_calls(JSON, reply(call())) == read_calls(SSE, sse(START, END, USAGE)) == CALLS
    messages = [{"role": "user", "content": "Read the guide."}, assistant(call()), tool()]
    result = read_results({"messages": messages}, CALLS)
    assert result == {KEY: fixture_digest(TEXT.replace("\r\n", "\n"))}
    assert TEXT not in repr(result)
    messages[-1] = tool(name="read")
    assert read_results({"messages": messages}, CALLS) == result


def test_fragmented_parallel_reads_must_pair_by_id():
    first, second = call(), call("two", "other.txt")
    first["function"]["arguments"] = '{"pa'
    start = frame(assistant({"index": 0, **first}, {"index": 1, **second}))
    update = frame({"tool_calls": [{"index": 0, "function": {"arguments": 'th": "' + PATH + '"}'}}]})
    calls = read_calls(SSE, sse(start, update, END))
    assert calls == {**CALLS, "two": "other.txt"}
    msg = assistant(call(), second)
    results = read_results({"messages": [msg, tool("two", "Another file"), tool()]}, calls)
    assert results == {KEY: fixture_digest(TEXT), "two": fixture_digest("Another file")}
    assert not read_results({"messages": [msg, tool()]}, calls)
    assert not read_results({"messages": [msg, tool(), tool()]}, calls)


@pytest.mark.parametrize(
    "body",
    [
        reply(call(), reason="length"),
        reply(call(), call()),
        reply(call(), {**call("other"), "function": {"name": "edit", "arguments": "{}"}}),
        reply({**call(), "function": {"name": "read", "arguments": '{"path":"x","offset":1}'}}),
        reply({**call(), "function": {**call()["function"], "other": "unclear"}}),
        reply({**call(), "function": {"name": "read", "arguments": '{"path":"x","path":"y"}'}}),
        reply({**call(), "id": []}),
        reply({**call(), "status": "failed"}),
        reply(call()).replace(b'"choices":', b'"choices": [], "choices":'),
        reply(call()).replace(b'"index": 0', b'"index": 1'),
        b'{"choices":[{"message":{"content":"read(path)"},"finish_reason":"tool_calls"}]}',
        b"\xff",
    ],
)
def test_bad_envelope_partial_or_ambiguous_read_is_ineligible(body):
    assert read_calls(JSON, body) == {}


@pytest.mark.parametrize(
    "body",
    [
        sse(START),
        sse(START, END).split(b"data: [DONE]")[0],
        sse(START, END, END),
        sse(START, START, END),
        sse(START, frame({}, "length")),
        sse(START, {"error": "broken"}, END),
        sse(START, END) + sse(START, END),
        sse({**START, "id": "one"}, {**END, "id": "two"}),
        sse(START, {**END, "model": "elsewhere"}),
        sse(frame(assistant({"index": 1, **call()})), END),
        sse(frame(assistant({"index": True, **call()})), END),
        sse(frame({"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}), END),
    ],
)
def test_incomplete_or_conflicting_streams_do_not_select_a_read(body):
    assert read_calls(SSE, body) == {}


@pytest.mark.parametrize(
    "messages",
    [
        [assistant(call(path="copy.md")), tool()],
        [assistant(call("another")), tool()],
        [assistant(call()), tool("another")],
        [assistant(call()), tool(name="other")],
        [assistant(call()), tool(isError=True)],
        [assistant(call()), tool(status="failed")],
        [assistant(call()), tool(truncated=True)],
        [assistant(call()), tool(text=[{"type": "text", "text": TEXT, "error": True}])],
        [assistant(call()), tool(text=[{"type": "text", "text": TEXT}])],
        [{**assistant(call()), "tool_call_id": KEY}, tool()],
        [assistant(call()), tool(), {"role": "user", "content": TEXT}],
        [assistant(call()), tool(), assistant(call()), tool()],
        [tool(), assistant(call()), tool()],
        [assistant(call()), assistant(call()), tool()],
        [assistant(call()), tool(text="\ud800")],
        [assistant(call()), tool(key=[])],
        [None, tool()],
    ],
)
def test_no_replay_partial_result_wrong_path_or_failed_tool(messages):
    assert read_results({"messages": messages}, CALLS) == {}
