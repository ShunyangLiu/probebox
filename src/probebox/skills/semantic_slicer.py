"""Cut a Skill into bounded slices and fence each one for a model to read.

A slice is one passage of prose or one piece of code, neighbouring ones of a long file together: small
enough to judge on its own, and carrying the lines it came from. The fence around it is the part of a
request that ProbeBox writes. Its tag carries a nonce chosen after the Skill was read, so nothing in
the Skill can close the element and pass for ProbeBox's own text.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

from probebox.skills.fences import fences
from probebox.skills.inputs import Entry, Omitted
from probebox.skills.text_types import CODE_TYPES as _CODE
from probebox.skills.text_types import PROSE_TYPES as _PROSE

MAX_SLICES = 24
SLICE_BYTES = 4096
# Prose is joined this generously while everything fits the slice limit; a longer document is joined more.
PROSE_BYTES = 1024
_JOINING = (PROSE_BYTES, 2 * PROSE_BYTES, SLICE_BYTES)
MANIFEST = "SKILL.md"
TAG = "untrusted_slice"
# Common Skill script types not sliced for semantic review: record them in not_sent so coverage
# stays fail-closed rather than reporting safe over unexamined scripts.
_UNEXAMINED_SCRIPTS = frozenset({
    ".cjs", ".jsx", ".mts", ".cts", ".tsx", ".psm1", ".psd1",
    ".zsh", ".ksh", ".fish", ".csh", ".dash",
    ".rb", ".pl", ".pm", ".php", ".lua", ".pyw", ".awk",
    ".go", ".rs", ".java", ".kt", ".swift",
    ".vbs", ".wsf", ".hta", ".applescript",
})
_XML_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# Four bytes is the longest a character takes in UTF-8, so this many characters always fit one slice.
_CHARS = SLICE_BYTES // 4


@dataclass(frozen=True)
class Slice:
    """One passage of a Skill's text and the lines it holds. ``baseline`` marks the frontmatter, and
    ``fenced`` the body of a whole fenced block, whose fences are the lines just outside."""

    index: int
    kind: str  # "text" or "code"
    path: str
    start_line: int
    end_line: int
    text: str
    language: str = ""
    baseline: bool = False
    fenced: bool = False


@dataclass(frozen=True)
class Document:
    """The slices a review reads, and what of the Skill's text they do not hold."""

    slices: tuple[Slice, ...]
    omitted: int  # passages that did not fit under MAX_SLICES
    not_sent: dict[str, str]  # file: why none of its text is in the slices


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def _decoded(data: bytes) -> tuple[str | None, str]:
    """A file's text, or why it has none: ``binary`` when it holds a NUL byte, and ``not UTF-8 text`` when
    it does not decode."""
    if b"\0" in data:
        return None, "binary"
    try:
        return data.decode("utf-8-sig"), ""
    except UnicodeDecodeError:
        return None, "not UTF-8 text"


def _paragraphs(lines: list[str], first: int, last: int) -> Iterator[Slice]:
    """The runs of non-blank lines from ``first`` up to ``last`` (0-based, end exclusive)."""
    start = None
    for number in range(first, last):
        if lines[number].strip():
            start = number if start is None else start
        elif start is not None:
            yield Slice(0, "text", "", start + 1, number, "\n".join(lines[start:number]))
            start = None
    if start is not None:
        yield Slice(0, "text", "", start + 1, last, "\n".join(lines[start:last]))


def _markdown(lines: list[str], manifest: bool) -> list[Slice]:
    """The passages of a Markdown file in order: its frontmatter when it is the manifest, then prose and
    fenced code."""
    passages: list[Slice] = []
    body = 0
    if manifest and len(lines) > 1 and lines[0] == "---" and "---" in lines[1:]:
        body = lines.index("---", 1) + 1
        passages.append(Slice(0, "text", "", 1, body, "\n".join(lines[:body]), baseline=True))
    cursor = body
    for language, start, code in fences(lines[body:]):
        passages += _paragraphs(lines, cursor, body + start - 1)
        end = body + start + (code.count("\n") + 1 if code else 0)
        if code:
            passages.append(Slice(0, "code", "", body + start + 1, end, code, language, fenced=True))
        cursor = end + 1
    passages += _paragraphs(lines, cursor, len(lines))
    return passages


def _piece(passage: Slice, kept: list[tuple[int, str]]) -> Slice:
    """The kept lines as one slice. Pieces cut from the same line are joined back without a break, so
    every slice is still exactly the lines it names. A piece is a part of its passage, no more the
    whole of a block."""
    text, previous = "", None
    for number, piece in kept:
        text += ("\n" if previous is not None and previous != number else "") + piece
        previous = number
    return replace(passage, start_line=kept[0][0], end_line=kept[-1][0], text=text, baseline=False, fenced=False)


def _split(passage: Slice) -> list[Slice]:
    """A passage longer than a slice, as consecutive pieces that each fit in one."""
    if _size(passage.text) <= SLICE_BYTES:
        return [passage]
    units = [(passage.start_line + number, line[at:at + _CHARS])
             for number, line in enumerate(passage.text.split("\n"))
             for at in range(0, len(line) or 1, _CHARS)]
    pieces: list[Slice] = []
    kept: list[tuple[int, str]] = []
    size = 0
    for number, piece in units:
        if kept and size + _size(piece) + 1 > SLICE_BYTES:
            pieces.append(_piece(passage, kept))
            kept, size = [], 0
        kept.append((number, piece))
        size += _size(piece) + 1
    return [*pieces, _piece(passage, kept)]


def _merge(passages: list[Slice], budget: int) -> list[Slice]:
    """The passages of one file, neighbouring prose joined while the two of them stay within ``budget``."""
    merged: list[Slice] = []
    for passage in passages:
        previous = merged[-1] if merged else None
        if (previous is not None and previous.kind == passage.kind == "text" and not previous.baseline
                and not passage.baseline and _size(previous.text) + 2 + _size(passage.text) <= budget):
            merged[-1] = replace(previous, end_line=passage.end_line,
                                 text=previous.text + "\n\n" + passage.text)
        else:
            merged.append(passage)
    return merged


def _pack(lines: list[str], pieces: list[Slice]) -> list[Slice]:
    """The slices of one file, neighbours sharing a slice while the lines of all of them fit in one:
    prose with prose, and either with code. A shared slice is the text of the lines it names, so a
    code block brings its fences, which are named and paid for like any other line; a block that
    does not fit stays a slice of its own. The frontmatter stays alone too, and so does a part cut
    out of a line, which is not whole lines."""
    packed: list[Slice] = []
    extendable = False  # whether the last slice is whole lines, other than the frontmatter
    for piece in pieces:
        whole = "\n".join(lines[piece.start_line - 1:piece.end_line])
        if extendable and whole == piece.text:
            # The opening fence of the first block and the closing fence of the last are lines of their own.
            first = packed[-1].start_line - (1 if packed[-1].fenced else 0)
            last = piece.end_line + (1 if piece.fenced and piece.end_line < len(lines) else 0)
            joined = "\n".join(lines[first - 1:last])
            if _size(joined) <= SLICE_BYTES:
                packed[-1] = replace(packed[-1], kind="text", language="", fenced=False,
                                     start_line=first, end_line=last, text=joined)
                continue
        packed.append(piece)
        extendable = whole == piece.text and not piece.baseline
    return packed


def slice_skill(entries: Iterable[Entry]) -> Document:
    """The text files of a Skill as slices: the manifest's passages first, then the other files by path,
    at most ``MAX_SLICES`` in all. A file system lists a directory as it likes, so the paths alone decide
    what is read first and what the limit leaves out.

    A short Skill keeps a slice to a few lines of prose, so that a finding points at them. Only when
    that would leave passages out are more paragraphs joined into one slice, up to the slice budget;
    when that still would, neighbouring prose and code of a file share a slice, where that leaves
    fewer of them.

    Every file with something in it that is not sliced is named in ``not_sent``, and so is every
    hidden file or directory, empty or not: none of it was read, and what was not read is not safe.
    """
    files: list[tuple[list[str], list[Slice]]] = []  # the lines of a file, and the slices cut from them
    not_sent: dict[str, str] = {}
    for name, data in sorted(entries, key=lambda entry: (entry[0] != MANIFEST, entry[0])):
        if isinstance(data, Omitted):
            not_sent[name] = data.reason
            continue
        if data is None:
            if not name.endswith("/"):
                not_sent[name] = "hidden file or directory"  # never read, so not known to be empty
            continue  # A directory's files follow as entries of their own.
        suffix = PurePosixPath(name).suffix.lower()
        held = suffix in _PROSE | _CODE  # A kind of file the slices hold.
        if not held and not (suffix in _UNEXAMINED_SCRIPTS or data.startswith(b"#!")):
            if data.strip():
                not_sent[name] = "uninspected non-text file"  # a PDF, an image, a document: not text a slice holds
            continue
        text, unreadable = _decoded(data)
        if unreadable:
            not_sent[name] = unreadable
            continue
        if not held:  # A script of a kind no slice holds: told apart above, and none of it is sent.
            if text.strip():
                not_sent[name] = "unsupported script"
            continue
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        while lines and not lines[-1]:
            lines.pop()
        if not lines or not any(line.strip() for line in lines):
            continue
        found = (_markdown(lines, name == MANIFEST) if suffix in _PROSE
                 else [Slice(0, "code", "", 1, len(lines), "\n".join(lines), suffix[1:])])
        sliced = [replace(piece, path=name) for passage in found for piece in _split(passage)]
        if sliced:
            files.append((lines, sliced))
    for budget in _JOINING:
        passages = [piece for _, found in files for piece in _merge(found, budget)]
        if len(passages) <= MAX_SLICES:
            break
    else:  # Joining prose alone still leaves passages out: each file then takes whichever of joined
        # prose and packed neighbours leaves fewer passages.
        passages = [piece for lines, found in files
                    for piece in min((_merge(found, SLICE_BYTES), _pack(lines, found)), key=len)]
    kept = tuple(replace(piece, index=number) for number, piece in enumerate(passages[:MAX_SLICES]))
    read = {piece.path for piece in kept}
    for _, found in files:
        if found[0].path not in read:
            not_sent.setdefault(found[0].path, "slice limit reached")
    return Document(kept, len(passages) - len(kept), not_sent)


def element_name(nonce: str) -> str:
    """The per-audit XML element name carrying the nonce."""
    return f"{TAG}_{nonce}"


def fence(nonce: str, attributes: str, text: str) -> str:
    """Untrusted text inside a well-formed XML element whose tag name carries the per-audit nonce."""
    tag = element_name(nonce)
    body = xml_escape(_XML_ILLEGAL.sub(" ", text))
    return f"<{tag} {attributes}>\n{body}\n</{tag}>"


def render(nonce: str, slices: Sequence[Slice]) -> str:
    """Every slice inside its own fence, in order."""
    return "\n\n".join(fence(nonce, _attributes(piece), piece.text) for piece in slices)


def _attributes(piece: Slice) -> str:
    role = ' role="manifest"' if piece.baseline else ""
    language = f' language="{quote(piece.language, safe="")}"' if piece.language else ""
    return (f'index="{piece.index}" path="{quote(piece.path, safe="/")}" '
            f'lines="{piece.start_line}-{piece.end_line}" kind="{piece.kind}"{language}{role}')
