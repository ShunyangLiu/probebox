"""The sanitized asset model: what may be written about a discovered asset, and what never is.

Discovery reads configuration that holds credentials, local paths, private hostnames and free
text. A report keeps structure only: program names, package names, option names, the *names* of
variables and headers, and the scheme, host and port of a URL. No value of an environment
variable or header is ever written, a command-line argument is reduced to one of the classes
below or dropped, and a path becomes a label relative to a search root.

The rule for everything that is not one of those known shapes is to leave it out. A word that
could be a package name could just as well be a credential, and a file name can hold anything a
file can.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

REDACTED = "<redacted>"
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 128 * 1024

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
# A path component made of letters, digits and a few ordinary separators.
_PLAIN_COMPONENT = re.compile(r"[\w. +@()\-]{1,64}\Z", re.UNICODE)
_SECRET_OPTION = re.compile(r"key|token|secret|passw|pwd|credential|\bpat\b|private", re.I)

# A value written after a credential-named option, header or variable, unless it is a reference. Shared by the
# hook audit, which looks for one in a command, and the baseline reader, which withholds one written in a reason.
INLINE_CREDENTIAL = re.compile(
    r"\b(?:[a-z0-9]+[_-])*(?:authorization|api[-_]?key|token|secret|passw(?:or)?d|credential)[a-z0-9_-]*[\"']?"
    r"\s*[:=]\s*[\"']?(?!\$|\{\{|<|%|env\.|(?:bearer|basic)\s+(?:\$|\{\{|<|%|env\.))[^\s\"'`|;&<>)]{4,}"
    r"|\b(?:bearer|basic)\s+(?!\$|\{\{|<|%|env\.)[a-z0-9._~+/=-]{12,}", re.I)

# Match known credential prefixes at the start of a string or after any non-alphanumeric separator
# so values such as "my-ghp_..." or "prefix_sk-live123456" are also caught.
_SECRET_PREFIXES = re.compile(
    r"(?:^(?:sk[-_]|pk[-_]|rk[-_]|hf_|r8_)"
    r"|(?:^|(?<=[^A-Za-z0-9]))(?:(?:sk|pk|rk)[-_][A-Za-z0-9]{6,}|(?:hf|r8)_[A-Za-z0-9]{6,}"
    r"|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza|ya29\.|npm_|"
    r"shpat_|shpca_|sppi_|dop_v1_|sbp_|vercel_|figd_))", re.I)
_SIGNED_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_VARIABLE = r"[A-Za-z_][A-Za-z0-9_]*"
_VARIABLE_NAME = re.compile(_VARIABLE + r"\Z")
# A reference to a variable or a prompted input rather than a value. Each form has a group of its
# own that holds exactly the variable's name, so that nothing else written in the template, such
# as the default after ``:-``, is ever taken for a name: ``${env.VAR}``, ``${input:name}``,
# ``${VAR}`` and ``${VAR:-default}``, ``$VAR``, ``%VAR%``, ``{{env.VAR}}``, ``<NAME>``, and the
# "YOUR_API_KEY" convention of documentation, which names no variable.
_REFERENCE = re.compile(
    rf"(?:\$\{{env[.:](?P<envdot>{_VARIABLE})\}}"
    rf"|\$\{{input:(?P<input>[A-Za-z_][A-Za-z0-9_.-]{{0,64}})\}}"
    rf"|\$\{{(?P<braced>{_VARIABLE})(?::[-\w]{{1,256}})?\}}"
    rf"|\$(?P<plain>{_VARIABLE})"
    rf"|%(?P<percent>{_VARIABLE})%"
    rf"|\{{\{{(?:env\.)?(?P<template>[A-Za-z_][A-Za-z0-9_.-]{{0,64}})\}}\}}"
    rf"|<(?P<angle>[A-Za-z_][A-Za-z0-9_. -]{{0,40}})>"
    rf"|\bYOUR[_ -][A-Z0-9_ -]{{3,40}}\b)")
# The forms that name something the environment cannot supply.
_PROMPTED = ("input",)


def _encoded_secret(component: str) -> bool:
    """One run of characters that mixes cases and digits the way an encoded secret does.

    Judged per component, because a long package name or path is long only by joining plain
    words, while a secret is long inside one word.
    """
    compact = re.sub(r"[-_.]", "", component)
    has_digit = any(character.isdigit() for character in compact)
    if len(compact) >= 24 and has_digit and any(c.isupper() for c in compact) and any(c.islower() for c in compact):
        return True
    return len(compact) >= 40 and has_digit


def secret_like(value: str) -> bool:
    """Whether a value should be treated as a credential. Biased towards yes: a false positive
    only hides something, a false negative would publish it."""
    text = value.strip()
    if not text:
        return False
    if _SECRET_PREFIXES.search(text) or _SIGNED_TOKEN.search(text) or _PRIVATE_KEY.search(text):
        return True
    if _HEX_BLOB.search(text):
        return True
    return any(_encoded_secret(part) for part in re.split(r"[/@\\]", text))


def _named(match: re.Match[str]) -> tuple[str, str] | None:
    """The form of a reference and the one name it holds, or None when it names nothing."""
    kind = match.lastgroup
    if kind is None:
        return None  # A documentation placeholder such as YOUR_API_KEY.
    name = match.group(kind)
    if kind == "angle" and not _VARIABLE_NAME.fullmatch(name):
        return None  # Prose in angle brackets, not the name of anything.
    return kind, name


def raw_references(value: str) -> list[str]:
    """Raw matched variable and input names for internal hashing (approval binding). Never written
    directly to a report; includes 1-character names to match ``resolve_references``."""
    names: list[str] = []
    for match in _REFERENCE.finditer(value):
        named = _named(match)
        if named and named[1] not in names:
            names.append(named[1])
    return names


def references(value: str) -> list[str]:
    """Sanitized names of the variables and prompted inputs a configuration value refers to."""
    names: list[str] = []
    for raw in raw_references(value):
        shown = variable_name(raw)
        if shown not in names:
            names.append(shown)
    return names


def value_class(value: Any) -> str:
    """What an environment or header *value* is, which is all a report says about it."""
    if value is None:
        return "empty"
    if not isinstance(value, str):
        return "literal"
    text = value.strip()
    if not text:
        return "empty"
    if secret_like(text):
        return "secret"
    # A template counts as a reference only when nothing but the reference gives it substance.
    if _REFERENCE.search(text) and len(_REFERENCE.sub("", text).strip(" :/=@")) <= 16:
        return "placeholder"
    return "literal"


def variable_name(name: Any) -> str:
    """A variable, header or tool name; a fixed marker when it is not a plain name, or when it
    is shaped like a credential. A key can carry a secret as well as a value can."""
    if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or secret_like(name):
        return REDACTED
    return name


def component(name: Any) -> str:
    """A name taken from the file system as a report shows it.

    The name itself when it is a plain one. Otherwise a stand-in that is always the same for the
    same name, so that a report can still be compared with the one before it, and that tells
    nothing: a name may carry a credential, markup, control characters or a private word.
    """
    if isinstance(name, str) and _PLAIN_COMPONENT.fullmatch(name) and not secret_like(name):
        return name
    digest = hashlib.sha256(str(name).encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"<name-{digest}>"


def shown_path(value: Any) -> str:
    """A path as an output writes it: each component shaped like a credential becomes the same
    stable placeholder a name gets, and every other component is kept as written.

    The reader or writer of the file uses the real path; what is written *about* the path passes
    here, so a directory or file named after a token is not published by the report naming it.
    """
    return "".join(part if part in ("/", "\\") or not secret_like(part) else component(part)
                   for part in re.split(r"([/\\])", str(value)))


_HOST = re.compile(r"[a-z0-9._:\[\]-]+\Z")


_RAW_HOST = re.compile(r"^(?:\[([^\]]*)\]|([^:/?#]*))", re.I)


def _raw_host(netloc: str) -> str:
    """The host as written. ``urlsplit`` lowercases the host it reports, which would hide the
    mixed case that is half of what an encoded token looks like."""
    hostinfo = netloc.rpartition("@")[2]
    match = _RAW_HOST.match(hostinfo)
    return (match.group(1) or match.group(2) or "") if match else ""


def _host_label(host: str, raw: str) -> str:
    """A host name, unless it is not one, or it or one of its labels could be a credential."""
    if not _HOST.fullmatch(host) or any(secret_like(label) for label in raw.split(".")):
        return REDACTED
    return host


def host_class(host: str) -> str:
    """Where a network host is: on this machine, on a private network, or elsewhere."""
    if not host:
        return "unknown"
    if host == "localhost" or host.endswith(".localhost") or host in ("0.0.0.0", "::"):
        return "loopback"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if address.is_loopback:
            return "loopback"
        return "private" if address.is_private else "public"
    if "." not in host or host.endswith((".local", ".internal", ".lan", ".home", ".corp", ".intranet")):
        return "private"
    return "public"


def _plain_segment(segment: str) -> bool:
    """A path segment that is an ordinary word. Tokens ride in paths as mixtures of cases and
    digits, so any such mixture, or anything long, is not shown."""
    if not re.fullmatch(r"[a-z0-9._~-]{1,32}", segment) or secret_like(segment):
        return False
    if any(character.isdigit() for character in segment) and any(character.isalpha() for character in segment):
        return re.fullmatch(r"v\d+", segment) is not None
    return True


_KNOWN_SCHEMES = frozenset({"http", "https", "ws", "wss", "sse", "stdio", "ftp", "file", "ssh", "unix", "mcp"})


def _safe_scheme(scheme: str) -> str:
    lowered = scheme.lower()
    return lowered if lowered in _KNOWN_SCHEMES else REDACTED


def sanitize_url(raw: str) -> dict[str, Any]:
    """Scheme, host, port and shape of a URL. Userinfo, query and fragment are never written."""
    result: dict[str, Any] = {"kind": "url", "scheme": "", "host": REDACTED, "port": None, "host_class": "unknown",
                              "has_userinfo": False, "has_query": False, "has_fragment": False, "path": REDACTED}
    if not isinstance(raw, str) or len(raw) > 4096 or any(character.isspace() for character in raw.strip()):
        result["invalid"] = True
        return result
    try:
        parts = urlsplit(raw.strip())
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        result["invalid"] = True
        return result
    # The scheme is judged as written: ``urlsplit`` lowercases it, which would hide a variable.
    if _REFERENCE.search(host) or _REFERENCE.search(raw.strip().partition("://")[0]):
        # A templated endpoint: name the variables, not the unfinished address.
        return {"kind": "url", "scheme": _safe_scheme(parts.scheme) if parts.scheme else REDACTED, "host": REDACTED,
                "port": None, "host_class": "unknown", "has_userinfo": False, "has_query": bool(parts.query),
                "has_fragment": bool(parts.fragment), "path": REDACTED, "references": references(raw)}
    segments = [segment for segment in parts.path.split("/") if segment]
    result.update({
        "scheme": _safe_scheme(parts.scheme) if parts.scheme else "",
        "host": _host_label(host, _raw_host(parts.netloc)) if host else REDACTED,
        "port": port,
        "host_class": host_class(host),
        "has_userinfo": parts.username is not None or parts.password is not None,
        "has_query": bool(parts.query),
        "has_fragment": bool(parts.fragment),
        "path": "/" + "/".join(segments) if 0 < len(segments) <= 4 and all(_plain_segment(s) for s in segments)
        else REDACTED,
    })
    return result


def resolve_references(value: Any, environment: Mapping[str, str], *,
                       encode: Callable[[str], str] = str) -> tuple[str | None, list[str]]:
    """A configuration value with its variable references filled from ``environment``.

    Returns the resolved value and no missing names, or None and the names that are not set. A
    prompted input and a documentation placeholder are not variables and are never filled: a value
    that relies on either cannot be resolved at all.
    """
    if not isinstance(value, str):
        return None, []
    missing: list[str] = []

    def replace(match: re.Match[str]) -> str:
        named = _named(match)
        if named is None:
            missing.append("<placeholder>")
            return match.group(0)
        if named[0] in _PROMPTED or named[1] not in environment:
            missing.append(named[1])
            return match.group(0)
        return encode(environment[named[1]])

    resolved = _REFERENCE.sub(replace, value)
    return (None if missing else resolved), sorted(set(missing))


def label_path(root_label: str, *parts: str) -> str:
    """A path as the report shows it: relative to a named root, with forward slashes."""
    pieces = [piece for part in parts for piece in part.replace("\\", "/").strip("/").split("/") if piece]
    joined = "/".join(component(piece) for piece in pieces)
    return f"{root_label}/{joined}" if joined else root_label


def failure_class(error: BaseException) -> str:
    """What went wrong, as a fixed word. The message is never repeated: it may hold a path or content."""
    if isinstance(error, PermissionError):
        return "permission-denied"
    if isinstance(error, FileNotFoundError):
        return "not-found"
    if isinstance(error, UnicodeDecodeError):
        return "not-utf8"
    if type(error).__name__ in {"SafeFsError", "JSONDecodeError", "TOMLDecodeError", "YAMLError", "ValueError"}:
        return "unsafe-or-invalid"
    return "io-error"


def home_of() -> str:
    """The user's home directory as an absolute path, taken from the environment and never
    resolved: the one root that ``--no-home`` withholds. That it is where it says is checked when
    it is opened, as for every other root, by walking to it without following a link."""
    return os.path.abspath(os.path.expanduser("~"))
