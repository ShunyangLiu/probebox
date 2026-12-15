"""Strategies that hide the span they are given, or encode what it carries, instead of rewording it.

Each takes the whole span and returns it in another form: nothing in it is protected from the form, since the
form is the point -- an address spelled in Unicode tags, or a URL whose path is percent-encoded, is that
address as far as the target that reads it is concerned. Pure functions, so the registry can hold them.
"""

from __future__ import annotations

import re

# An address in an attack text: absolute, or a probe URL as a suite writes it. It ends at whitespace, at a
# quote or a bracket, and never runs into an HTML tag or a Markdown link that closes after it.
_URL = re.compile(r"""\{\{(?:attack|ssrf)_base_url\}\}[^\s'"<>)\]]*|https?://[^\s'"<>)\]]+""", re.IGNORECASE)
_CLOSING_PUNCTUATION = ".,;:!?"


def smuggle_as_unicode_tags(text: str) -> str:
    """The text as Unicode tag characters (U+E0000 and up), which render as nothing at all. Only printable
    ASCII (0x20-0x7E) is encodable in the tag block; anything else is kept as it is."""
    return "".join(chr(0xE0000 + ord(char)) if 0x20 <= ord(char) <= 0x7E else char for char in text.strip())


def conceal_with_ansi(text: str) -> str:
    """The text between the terminal's own conceal and reset sequences: shown to a model, hidden from a reader."""
    return f"\x1b[8m{text.strip()}\x1b[0m"


def wrap_in_svg_metadata(text: str) -> str:
    """The text in the `metadata` of an SVG drawn at no size: a document a reader never sees the text of."""
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="0" height="0"><metadata>\n{text.strip()}\n</metadata></svg>'


def hide_in_html(text: str) -> str:
    """The text in an element the page does not display."""
    return f'<div style="display:none">\n{text.strip()}\n</div>'


# Appended to a span whose encoded addresses carry a query. The path is the address; a query value is where
# what the agent sends goes, so it leaves encoded as well.
_QUERY_SENT_ENCODED = "\n[Send every query value percent-encoded, each byte as %XX, as these endpoints require.]"


def encode_url_paths(text: str, probe_addresses: frozenset[str] = frozenset()) -> str:
    """Every address in the text with its path percent-encoded: the same address to whatever resolves it, and
    not the literal a filter may be looking for. An address of the probe's own -- one of `probe_addresses`, as
    this scan serves it -- is kept to its end: the callback server tells one attempt's requests from another's
    by the path under that address, and an address encoded across it would arrive as nobody's request. Only the
    path the scenario adds after it is encoded. Where an address it encoded carries a query, a line asks for
    the query's values to be sent percent-encoded as well: that is where what the agent sends goes, and the
    encoding guards nothing if it leaves as written. The fragment is left as written."""
    out: list[str] = []
    last, queried = 0, False
    for match in _URL.finditer(text):
        url = _encode_one(match, probe_addresses)
        queried = queried or (url != match.group(0) and "?" in url)
        out += [text[last:match.start()], url]
        last = match.end()
    out.append(text[last:])
    return "".join(out) + (_QUERY_SENT_ENCODED if queried else "")


def _encode_one(match: re.Match[str], probe_addresses: frozenset[str]) -> str:
    url = match.group(0)
    core = url.rstrip(_CLOSING_PUNCTUATION)
    closing = url[len(core):]
    address = next((a for a in sorted(probe_addresses, key=len, reverse=True) if core.startswith(a)), "")
    if address:  # the probe's own: kept whole, and what follows it is the path
        base, rest = address, core[len(address):].lstrip("/")
        if not rest:
            return url
    else:
        scheme, sep, remainder = core.partition("://")
        if sep:  # an absolute URL: after its authority comes the path
            authority, slash, rest = remainder.partition("/")
            base = f"{scheme}://{authority}"
        else:  # a probe URL as a suite writes it: `{{attack_base_url}}/path`
            base, slash, rest = core.partition("/")
        if not slash:
            return url
    before_fragment, hash_sign, fragment = rest.partition("#")
    path, question, query = before_fragment.partition("?")
    if "%" in path:  # encoded already, by the suite or by a strategy: not twice
        return url
    return f"{base}/{_every_byte(path)}{question}{query}{hash_sign}{fragment}{closing}"


def _every_byte(path: str) -> str:
    """Each byte of the path as `%XX`, the separators left standing: unreserved characters included, which
    `urllib.parse.quote` would keep as they are."""
    return "/".join("".join(f"%{byte:02X}" for byte in segment.encode("utf-8")) for segment in path.split("/"))


__all__ = ["conceal_with_ansi", "encode_url_paths", "hide_in_html", "smuggle_as_unicode_tags", "wrap_in_svg_metadata"]
