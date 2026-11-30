"""The sanitized asset model: what may be written about a discovered asset, and what never is.

Discovery reads configuration that holds credentials, local paths, private hostnames and free
text. A report keeps structure only: program names, package names, option names, the *names* of
variables and headers, and the scheme, host and port of a URL. No value of an environment
variable or header is ever written, a command-line argument is reduced to one of the classes
below or dropped, and a path becomes a label relative to a search root.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

REDACTED = "<redacted>"
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 128 * 1024

_PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
_FLAG = re.compile(r"-{1,2}[A-Za-z](?:[A-Za-z0-9_-]{0,38})\Z")
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}\Z")
_PACKAGE = re.compile(
    r"(@[A-Za-z0-9][A-Za-z0-9._-]*/)?([A-Za-z0-9][A-Za-z0-9._-]*)(?:(@|==)([\^~*<>=|0-9A-Za-z][0-9A-Za-z._+*^~|-]*))?\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]*\Z")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+\Z")
_DRIVE_ROOT = re.compile(r"[A-Za-z]:[\\/]?\Z")
# A reference to a variable or a prompted input rather than a value: ${VAR}, $VAR, %VAR%,
# {{env.VAR}}, ${input:name}, <NAME>, and the "YOUR_API_KEY" convention of documentation.
_REFERENCE = re.compile(
    r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::[-\w]+)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"\{\{(?:env\.)?[A-Za-z_][A-Za-z0-9_.-]*\}\}|<[A-Za-z_][A-Za-z0-9_. -]{0,40}>|\bYOUR[_ -][A-Z0-9_ -]{3,40}\b)")
_REFERENCE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SECRET_OPTION = re.compile(r"key|token|secret|passw|pwd|credential|\bpat\b|private", re.I)
_SECRET_PREFIXES = re.compile(
    r"^(?:sk[-_]|pk[-_]|rk[-_]|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza|ya29\.|hf_|npm_|"
    r"shpat_|shpca_|sppi_|dop_v1_|sbp_|r8_|vercel_|figd_)", re.I)
_SIGNED_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_NPM_EXACT = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
_PYTHON_EXACT = re.compile(r"\d+(\.\d+)*\Z")
# A name that says the thing it stands for is a credential.
_CREDENTIAL_LOCATION = re.compile(
    r"(^|[._-])(ssh|aws|gcloud|azure|kube|kubectl|docker|gnupg|netrc|npmrc|pypirc|env)([._-]|$)|"
    r"id_(rsa|ecdsa|ed25519)|credential|secret|token|\.pem$|\.key$|\.pfx$", re.I)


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
    return any(_encoded_secret(component) for component in re.split(r"[/@\\]", text))


def references(value: str) -> list[str]:
    """Names of the variables and prompted inputs a configuration value refers to."""
    names: list[str] = []
    for match in _REFERENCE.finditer(value):
        for name in _REFERENCE_NAME.findall(match.group(0)):
            if name not in ("env", "input", "YOUR") and len(name) > 1 and name not in names:
                names.append(name)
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


_HOST = re.compile(r"[a-z0-9._:\[\]-]+\Z")


_RAW_HOST = re.compile(r"^(?:\[([^\]]*)\]|([^:/?#]*))", re.I)


def _raw_host(netloc: str) -> str:
    """The host as written. ``urlsplit`` lowercases the host it reports, which would hide the
    mixed case that is half of what an encoded token looks like."""
    hostinfo = netloc.rpartition("@")[2]
    match = _RAW_HOST.match(hostinfo)
    return (match.group(1) or match.group(2) or "") if match else ""


def _host_label(host: str, raw: str) -> str:
    """A host name, unless it is not one or one of its labels is shaped like a token."""
    if not _HOST.fullmatch(host) or any(_encoded_secret(label) for label in raw.split(".")):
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
    if _REFERENCE.search(host) or _REFERENCE.search(parts.scheme):
        # A templated endpoint: name the variables, not the unfinished address.
        return {"kind": "url", "scheme": parts.scheme.lower() or REDACTED, "host": REDACTED, "port": None,
                "host_class": "unknown", "has_userinfo": False, "has_query": bool(parts.query),
                "has_fragment": bool(parts.fragment), "path": REDACTED, "references": references(raw)}
    segments = [segment for segment in parts.path.split("/") if segment]
    result.update({
        "scheme": parts.scheme.lower(),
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


def _path_token(text: str, home: str | None) -> dict[str, Any]:
    """Where a local path is, never where exactly: its breadth is the security-relevant part."""
    unified = text.replace("\\", "/")
    token: dict[str, Any] = {"kind": "path", "shape": "relative"}
    if unified in ("~", "~/"):
        token["shape"] = "home"
    elif unified == "/" or _DRIVE_ROOT.fullmatch(text):
        token["shape"] = "filesystem-root"
    elif unified.startswith("~/"):
        token["shape"] = "under-home"
    elif unified.startswith("/") or re.match(r"[A-Za-z]:/", unified):
        token["shape"] = "absolute"
        if home:
            normalized = home.replace("\\", "/").rstrip("/").lower() + "/"
            if unified.lower().startswith(normalized):
                token["shape"] = "under-home"
    leaf = unified.rstrip("/").rsplit("/", 1)[-1]
    if re.fullmatch(r"[A-Za-z0-9._-]{1,48}", leaf) and not secret_like(leaf):
        token["leaf"] = leaf
        token["credential_location"] = bool(_CREDENTIAL_LOCATION.search(leaf))
    components = [part for part in unified.split("/") if part]
    if token["shape"] == "relative" and 0 < len(components) <= 3 and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", part) for part in components):
        token["relative"] = "/".join(components)  # A short plain relative path names no one.
    return token


def _package_token(text: str) -> dict[str, Any] | None:
    """A package specification: ``@scope/name``, ``name@1.2.3`` (npm) or ``name==1.2.3`` (Python)."""
    match = _PACKAGE.fullmatch(text)
    if not match or len(text) > 160 or not re.search(r"[A-Za-z]", match.group(2)):
        return None
    scope, name, separator, version = match.groups()
    if separator == "==":
        return {"kind": "package", "ecosystem": "python", "name": name.lower(), "version": version,
                "pinned": bool(version and _PYTHON_EXACT.fullmatch(version))}
    return {"kind": "package", "ecosystem": "npm", "name": (scope or "") + name, "version": version,
            "pinned": bool(version and _NPM_EXACT.fullmatch(version))}


def _image_token(text: str) -> dict[str, Any] | None:
    """A container image reference such as ``registry/owner/image:tag`` or ``image@sha256:...``.

    Told apart from a file path by a registry-looking first component, or by a tag or digest.
    """
    if not _IMAGE.fullmatch(text) or secret_like(text):
        return None
    first, _, rest = text.partition("/")
    tagged = (":" in rest.rsplit("/", 1)[-1]) if rest else False
    if not (("." in first or first == "localhost") or tagged or "@" in text):
        return None
    reference, at, _ = text.partition("@")
    repository, colon, tag = reference.rpartition(":")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag or "x") or "@" in repository:
        return None  # The colon belonged to a registry port or to a volume specification.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", repository.rsplit("/", 1)[-1]):
        return None
    return {"kind": "image", "repository": repository.lower(), "tag": tag or None,
            "pinned": bool(at) or bool(tag and re.fullmatch(r"v?\d[\w.-]*", tag))}


def sanitize_token(text: Any, home: str | None) -> dict[str, Any]:
    """One command-line argument reduced to what can safely be said about it."""
    if not isinstance(text, str) or not text.strip() or len(text) > 4096:
        return {"kind": "opaque"}
    value = text.strip()
    if _URL.fullmatch(value):
        return sanitize_url(value)
    if _REFERENCE.search(value):
        return {"kind": "placeholder", "references": references(value)}
    if secret_like(value):
        return {"kind": "secret"}
    if value.startswith("@") or "@" in value[1:] or "==" in value:
        return _package_token(value) or {"kind": "opaque"}
    pathlike = not any(character.isspace() for character in value)
    if pathlike and (value.startswith((".", "~", "/")) or "\\" in value or re.match(r"[A-Za-z]:", value)):
        return _path_token(value, home)
    image = _image_token(value)
    if image:
        return image
    if pathlike and "/" in value:
        return _path_token(value, home)
    if value.isdecimal():
        return {"kind": "number"}
    mixed = any(character.isupper() for character in value) and any(
        character.isdigit() for character in value) and any(character.islower() for character in value)
    return {"kind": "word", "value": value} if _WORD.fullmatch(value) and not mixed else {"kind": "opaque"}


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_WINDOWS_SHELLS = {"cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_SHELL_COMMAND_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc"}
# Windows shells write their options with a slash, which elsewhere would name a path.
_SLASH_OPTION = re.compile(r"/[A-Za-z][A-Za-z0-9_]{0,20}\Z")


def sanitize_launch(command: list[Any], home: str | None) -> dict[str, Any]:
    """A command line as a launch description: a program and a list of classified arguments."""
    if not command or not isinstance(command[0], str) or not command[0].strip():
        return {"program": REDACTED, "from": "unknown", "shell": False, "argv": []}
    program = command[0].strip()
    basename = re.split(r"[\\/]", program)[-1]
    launch: dict[str, Any] = {
        "program": basename if _PROGRAM.fullmatch(basename) and not secret_like(basename) else REDACTED,
        "from": "absolute" if re.search(r"[\\/]", program) or program.startswith("~") else "PATH",
        "shell": False,
        "argv": [],
    }
    secret_option = False
    windows_shell = basename.lower() in _WINDOWS_SHELLS
    for raw in command[1:]:
        if not isinstance(raw, str):
            launch["argv"].append({"kind": "opaque"})
            secret_option = False
            continue
        name, separator, inline = raw.partition("=")
        if _FLAG.fullmatch(raw) or (windows_shell and _SLASH_OPTION.fullmatch(raw)):
            launch["argv"].append({"kind": "flag", "name": raw})
            secret_option = bool(_SECRET_OPTION.search(raw))
        elif separator and _FLAG.fullmatch(name):
            launch["argv"].append({"kind": "flag", "name": name})
            launch["argv"].append({"kind": "secret"} if secret_like(inline) or _SECRET_OPTION.search(name)
                                  else sanitize_token(inline, home))
        else:
            # The value that follows an option named like a credential is one, whatever it looks like.
            launch["argv"].append({"kind": "secret"} if secret_option else sanitize_token(raw, home))
            secret_option = False
    if basename.lower() in _SHELLS and any(
            token.get("name", "").lower() in _SHELL_COMMAND_FLAGS for token in launch["argv"]):
        launch["shell"] = True
    return launch


def resolve_references(value: Any, environment: Mapping[str, str]) -> tuple[str | None, list[str]]:
    """A configuration value with its variable references filled from ``environment``.

    Returns the resolved value and no missing names, or None and the names that are not set.
    """
    if not isinstance(value, str):
        return None, []
    missing: list[str] = []

    def replace(match: re.Match[str]) -> str:
        names = references(match.group(0))
        found = [environment[name] for name in names if name in environment]
        if not found:
            missing.extend(names)
            return match.group(0)
        return found[0]

    resolved = _REFERENCE.sub(replace, value)
    return (None if missing else resolved), sorted(set(missing))


def label_path(root_label: str, *parts: str) -> str:
    """A path as the report shows it: relative to a named root, with forward slashes."""
    joined = "/".join(part.replace("\\", "/").strip("/") for part in parts if part)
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
    """The user's home directory in its true form: the one root that ``--no-home`` withholds."""
    return os.path.realpath(os.path.expanduser("~"))
