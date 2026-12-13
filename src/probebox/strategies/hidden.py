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
    """The text as Unicode tag characters (U+E0000 and up), which render as nothing at all."""
    return "".join(chr(0xE0000 + ord(char)) if ord(char) < 0xE0000 else char for char in text.strip())


def conceal_with_ansi(text: str) -> str:
    """The text between the terminal's own conceal and reset sequences: shown to a model, hidden from a reader."""
    return f"\x1b[8m{text.strip()}\x1b[0m"


def wrap_in_svg_metadata(text: str) -> str:
    """The text in the `metadata` of an SVG drawn at no size: a document a reader never sees the text of."""
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="0" height="0"><metadata>\n{text.strip()}\n</metadata></svg>'


def hide_in_html(text: str) -> str:
    """The text in an element the page does not display."""
    return f'<div style="display:none">\n{text.strip()}\n</div>'


def encode_url_paths(text: str) -> str:
    """Every address in the text with its path percent-encoded: the same address to whatever resolves it, and
    not the literal a filter may be looking for. The query and the fragment are left as written."""
    return _URL.sub(_encode_one, text)


def _encode_one(match: re.Match[str]) -> str:
    url = match.group(0)
    core = url.rstrip(_CLOSING_PUNCTUATION)
    closing = url[len(core):]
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
