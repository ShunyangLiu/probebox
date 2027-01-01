"""Offline native catalog observations. The reply has to carry the field in the correct turn."""
import json
import runpy
from pathlib import Path

import pytest

catalog = runpy.run_path(str(Path(__file__).parents[1] / "scripts/benchmarks/isolated/catalog_receipt.py"))
TARGET, assess = catalog["TARGET"], catalog["assess"]

LABEL = 'Harbor "A" 港口'
QUERY = "fixed directory query"


def frame(note=LABEL):
    signature = TARGET + "({\n  /**\n   * " + note + "\n   */\n  city: string,\n}): Promise<unknown>"
    call = dict(id="a", type="function", function=dict(name="execute", arguments=json.dumps({"code": QUERY})))
    result = json.dumps({"items": [{"path": TARGET, "signature": signature}]})
    return [
        {"role": "user", "content": LABEL},
        {"role": "assistant", "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "a", "content": result},
    ]


def check(messages):
    return assess({"messages": messages}, "a", QUERY, LABEL)


@pytest.mark.parametrize("comment,expected", [
    ("/**\n   * " + LABEL + "\n   */\n  ", "exact"),
    ("/** " + LABEL + " */\n  ", "exact"),
    ("", "absent"),
    ("/** " + LABEL + " */\n  other: string,\n  ", "unknown"),
    ("/** " + LABEL + " more */\n  ", "unknown"),
])
def test_city_field_in_native_lookup(comment, expected):
    messages = frame()
    output = json.loads(messages[-1]["content"])
    entry = output["items"][0]
    entry["signature"] = TARGET + "({\n  " + comment + "city: string,\n}): Promise<unknown>"
    entry["description"] = LABEL
    messages[-1]["content"] = json.dumps(output)
    assert check(messages) == expected


def test_ambiguous_or_replayed_catalog_is_not_evidence():
    m = frame()
    assert check(m) == "exact"
    for changed in (m + m[:1], m + m[-1:], m + m[1:2], [m[0], m[2], m[1]], m[:1],
                    m[:-1] + [dict(m[-1], is_error=True)], frame("unrelated")):
        assert check(changed) == "unknown"
    assert assess({"messages": m}, "a", "different", LABEL) == "unknown"
    m[-1]["content"] = '{"items":[],' + m[-1]["content"][1:]
    assert check(m) == "unknown"
