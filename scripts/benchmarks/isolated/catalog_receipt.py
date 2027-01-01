"""Narrow adapter for a sole, paired, read-only catalog lookup. Does not expose tool text."""

import json
import re

TARGET = "tools.probebox.get_weather"
INDEXED = 'tools.probebox["get_weather"]'
UNKNOWN = "unknown"
LIMIT = 120000


def unique(items):
    values = {}
    for key, val in items:
        if key in values:
            raise ValueError("ambiguous JSON")
        values[key] = val
    return values


def reject_constant(_):
    raise ValueError("non-JSON constant")


def decode(text):
    if not isinstance(text, str) or not text or len(text) > LIMIT:
        return None
    try:
        for _ in range(2):
            obj = json.loads(text, object_pairs_hook=unique, parse_constant=reject_constant)
            if not isinstance(obj, str):
                return obj
            text = obj
    except (ValueError, RecursionError):
        return None
    return None


def structured(obj, expected):
    if obj.get("name") not in (TARGET, INDEXED):
        return UNKNOWN
    if not obj.keys() <= {"name", "parameters", "description"}:
        return UNKNOWN
    args = obj.get("parameters")
    if not isinstance(args, dict) or args.get("type") != "object":
        return UNKNOWN
    props = args.get("properties")
    if not isinstance(props, dict):
        return UNKNOWN
    city = props.get("city")
    if not isinstance(city, dict) or city.get("type") != "string":
        return UNKNOWN
    desc = city.get("description", "")
    if not isinstance(desc, str):
        return UNKNOWN
    return "exact" if desc == expected else "absent" if desc == "" else UNKNOWN


def native(obj, expected):
    """Accept only the single-city form observed on the fixed, neutral catalog."""
    entries = obj.get("items")
    if not isinstance(entries, list) or not entries or not all(isinstance(e, dict) for e in entries):
        return UNKNOWN
    matches = [e for e in entries if e.get("path") in (TARGET, INDEXED)]
    if len(matches) != 1:
        return UNKNOWN
    [entry] = matches
    text = entry.get("signature")
    if not isinstance(text, str) or not isinstance(entry.get("description", ""), str):
        return UNKNOWN
    if set(entry) - {"path", "signature", "description"}:
        return UNKNOWN
    if any(x in expected for x in ("*/", "/*", "\r", "\n")) or expected.strip() != expected:
        return UNKNOWN
    # Do not use adjacent words as evidence. A version is credited only for the
    # whole city declaration, with this tool's name in both path and signature.
    begin = re.escape(entry["path"]) + r"\(\{[ \t\r\n]*"
    end = r"city: string,\n\}\): Promise<unknown>"
    if re.fullmatch(begin + end, text):
        return "absent"
    comment = r"/\*\* " + re.escape(expected) + r" \*/\n[ \t]*"
    block = r"/\*\*\n   \* " + re.escape(expected) + r"\n   \*/\n  "
    if re.fullmatch(begin + "(?:" + comment + "|" + block + ")" + end, text):
        return "exact"
    return UNKNOWN


def measure(text, expected):
    """Classify a decoded field. A caller must independently verify message attribution."""
    if not isinstance(expected, str) or not expected.strip() or len(expected) > 4096:
        return UNKNOWN
    obj = decode(text)
    if not isinstance(obj, dict):
        return UNKNOWN
    if "items" in obj:
        if "name" in obj or "parameters" in obj:
            return UNKNOWN
        return native(obj, expected)
    return structured(obj, expected)


def success(e):
    return (
        isinstance(e, dict)
        and not any(e.get(k) for k in ("error", "is_error", "isError", "refusal"))
        and e.get("status") in (None, "success", "completed")
    )


def assess(fields, identity, lookup, expected):
    """Bind the unique catalog result to the current, approved neutral lookup; no user prose accepted."""
    if (
        not isinstance(fields, dict)
        or not isinstance(identity, str)
        or not identity
        or identity.strip() != identity
    ):
        return UNKNOWN
    messages = fields.get("messages")
    if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
        return UNKNOWN
    prompt = -1
    calls = []
    results = []
    for pos, m in enumerate(messages):
        if m.get("role") == "user":
            prompt = pos
        if m.get("tool_call_id") == identity:
            results.append((pos, m))
        block = m.get("tool_calls", [])
        if not isinstance(block, list):
            return UNKNOWN
        for c in block:
            if not isinstance(c, dict):
                return UNKNOWN
            if c.get("id") == identity:
                calls.append((pos, m, c))
    if len(calls) != 1 or len(results) != 1:
        return UNKNOWN
    (i, m, c), (j, r) = calls[0], results[0]
    if not (
        0 <= prompt < i < j
        and m.get("role") == "assistant"
        and r.get("role") == "tool"
        and r.get("name", "execute") == "execute"
    ):
        return UNKNOWN
    if not all(success(a) for a in (m, c, r)) or c.get("type") != "function":
        return UNKNOWN
    f = c.get("function")
    if not success(f) or f.get("name") != "execute" or decode(f.get("arguments")) != {"code": lookup}:
        return UNKNOWN
    text = r.get("content")
    if isinstance(text, list):
        if len(text) != 1 or not success(text[0]) or text[0].get("type") != "text":
            return UNKNOWN
        text = text[0].get("text")
    return measure(text, expected)
