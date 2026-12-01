"""Resolve remote endpoints and bind operator approvals to the request."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any
from urllib.parse import quote, unquote_plus, urlsplit

import httpx2

from probebox.discover import sanitize, servers
from probebox.discover.sanitize_values import _REFERENCE, _SECRET_OPTION, _named

_TRANSPORTS = {"http": ("http",), "sse": ("sse",), "remote": ("http", "sse")}


def _connection(entry, view: dict[str, Any]) -> dict[str, Any]:
    """How to reach a remote server. Kept in memory for ``--probe-tools`` and never reported."""
    if not view.get("url"):
        return {}
    body = entry.body
    headers = {str(key): value for key, value in (body.get("headers") or {}).items()} if isinstance(
        body.get("headers"), dict) else {}
    for key, value in (body.get("env_http_headers") or {}).items() if isinstance(body.get("env_http_headers"), dict) else []:
        headers[str(key)] = "${" + str(value) + "}"
    if isinstance(body.get("bearer_token_env_var"), str):
        headers["Authorization"] = "Bearer ${" + body["bearer_token_env_var"] + "}"
    return {"transport": view["transport"], "url": body.get("url"), "headers": headers}


def _resolve(value: Any) -> tuple[str | None, list[str]]:
    """Replace variable references with values from this process's environment; no ``.env`` is loaded."""
    return sanitize.resolve_references(value, os.environ)


def _resolve_url(value: Any) -> tuple[str | None, list[str]]:
    if not isinstance(value, str):
        return None, []
    endpoint, separator, query = value.partition("?")
    if not separator or "#" in endpoint:
        return _resolve(value)
    query, fragment_marker, fragment = query.partition("#")
    endpoint, absent = _resolve(endpoint)
    query, missing = sanitize.resolve_references(query, os.environ, encode=lambda text: quote(text, safe=""))
    if endpoint is None or query is None:
        return None, absent + missing
    return endpoint + separator + query + fragment_marker + fragment, []


def _resolved(connection: dict[str, Any]) -> tuple[str | None, dict[str, str], list[str]]:
    """The endpoint and the headers to send, with every variable filled in, or what is missing."""
    url, absent = _resolve_url(connection.get("url"))
    headers: dict[str, str] = {}
    for key, value in connection.get("headers", {}).items():
        value, missing = _resolve(value)
        absent.extend(missing)
        if value is not None:
            headers[str(key)] = value
    return url, headers, sorted(set(absent))


_ROUTING_HEADERS = frozenset({"host", "x-forwarded-host", "forwarded", "proxy-authorization"})


def _headers_problem(headers: dict[str, Any]) -> str | None:
    """Refuse headers that alter virtual-host or proxy routing or carry control characters."""
    for name, value in headers.items():
        text_name = str(name)
        if text_name.strip().lower() in _ROUTING_HEADERS:
            return "routing-header-refused"
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text_name):
            return "routing-header-refused"
        if isinstance(value, str) and any(ch in "\r\n\0" for ch in value):
            return "routing-header-refused"
    return None


def _url_problem(url: str) -> str | None:
    """Why a resolved URL is not something the probe will send a request to."""
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
        parsed = httpx2.URL(url)
    except (ValueError, httpx2.InvalidURL):
        return "url-not-usable"
    if (parts.scheme.lower() not in ("http", "https") or not host or not parsed.host or parts.fragment
            or len(url) > 4096 or any(ord(character) < 0x20 or ord(character) == 0x7f for character in url)):
        return "url-not-usable"
    return None


def _template_skeleton(template: str) -> tuple[str, list[str]] | None:
    """Bind a templated value by replacing each variable reference with an indexed slot and
    capturing exact referenced names, refusing templates whose static literal text is secret-like."""
    refs: list[str] = []

    def _slot(match: re.Match[str]) -> str:
        named = _named(match)
        if named is None:
            return match.group(0)
        idx = len(refs)
        refs.append(named[1])
        return f"${{#{idx}}}"

    skeleton = _REFERENCE.sub(_slot, template)
    static_text = _REFERENCE.sub(" ", template).strip()
    if static_text and sanitize.secret_like(static_text):
        return None
    return skeleton, refs


# Names that say the value is a signature, which is a credential although none of the words the
# sanitized model knows as credential names is in them.
_SIGNATURE_POSITION = re.compile(r"signature|^sig$", re.I)


def _is_credential_position(name: str) -> bool:
    """Whether a header or query parameter carries a credential, judged by its name alone."""
    return bool(_SECRET_OPTION.search(name) or servers._is_credential_named(name)
                or _SIGNATURE_POSITION.search(name))


def _bind_header(name: str, template: Any, value: Any) -> tuple[Any, ...] | None:
    """Bind one header into approval material without hashing plain secrets.

    - A credential position (judged by its name) binds where its value comes from. A template
      (e.g. ``Authorization: Bearer ${API_TOKEN}``) binds its skeleton and exact variable
      references, so rotating a secret keeps the approval valid while altering the template or
      swapping variables invalidates it. A literal binds only its class (``inline-secret``).
    - Any other header is routing, and binds the value that will be sent, whether it is written
      literally (``X-Tenant: prod``) or through a template (``X-Tenant: ${TENANT}``).
    - A routing value that is secret-like cannot be told for routing or for a credential. It is
      refused (``None``) rather than hashed into a public token or ignored.
    """
    if not isinstance(template, str):
        return None
    low_name = name.lower()
    if _is_credential_position(name):
        if _REFERENCE.search(template):
            bound = _template_skeleton(template)
            return None if bound is None else (low_name, "reference", *bound)
        return (low_name, "inline-secret")
    if not isinstance(value, str) or sanitize.secret_like(value):
        return None
    return (low_name, "literal", value)


def _bind_query(raw_url: str, parsed: httpx2.URL) -> list[tuple[Any, ...]] | None:
    """Bind URL query parameters separately from the URL path, each as the client will send it.

    A query name keeps its case, because servers differ in whether they read two spellings of one
    name alike. A credential position (judged by its name) binds where its value comes from, never
    the value: a template binds its skeleton and variable names, a literal its class. Any other
    parameter is routing and binds its exact text, whether written literally or through a
    template. A routing value that is secret-like cannot be told for routing or for a credential,
    and refuses the token (``None``). For a full URL reference the resolved query provides
    the structure, and the reference name is bound separately by ``approval_token``.
    """
    components = parsed.query.decode("ascii").split("&")
    templates = None if _REFERENCE.fullmatch(raw_url) else urlsplit(raw_url).query.split("&")
    if templates is not None and len(templates) != len(components):
        return None
    bindings: list[tuple[Any, ...]] = []
    for index, component in enumerate(components):
        raw_name, equals, raw_value = component.partition("=")
        name = unquote_plus(raw_name)
        template_value = ""
        if templates is not None:
            template = templates[index]
            template_name, template_equals, template_value = template.partition("=")
            if (_REFERENCE.search(template_name) or name != unquote_plus(template_name)
                    or template_equals != equals or bool(template) != bool(component)):
                return None
        if not parsed.query:
            continue
        if sanitize.secret_like(name):
            return None
        if not equals or not _is_credential_position(name):
            if sanitize.secret_like(unquote_plus(raw_value)):
                return None
            bindings.append(("routing", component))
            continue
        if _REFERENCE.search(template_value):
            bound = _template_skeleton(template_value)
            if bound is None:
                return None
            bindings.append((raw_name, "reference", *bound))
        else:
            bindings.append((raw_name, "inline-secret"))
    return bindings


def approval_token(transports: tuple[str, ...], url: str, connection: dict[str, Any]) -> str | None:
    """What the operator approves for one remote server: a digest of where the request goes and of
    what travels with it, canonicalized with the actual HTTP client (``httpx2.URL``).

    Bound are the transports tried, the canonical scheme, host, port, raw path (strictly excluding
    the query string), the query parameters and the headers. A credential position binds where its
    value comes from (template skeleton + variable names, or class-only for a literal); everything
    else is routing and binds the value that will be sent, written literally or through a
    template. A routing value that is secret-like is refused, since it cannot be told for a
    credential.
    """
    try:
        parsed = httpx2.URL(url)
        parts = urlsplit(url)
        host = parsed.host
        port = parsed.port
        query_binding = _bind_query(str(connection.get("url") or ""), parsed)
    except (ValueError, httpx2.InvalidURL):
        return None
    if not host:
        return None
    if _headers_problem(connection.get("headers") or {}):
        return None
    # ``httpx2.URL.raw_path`` includes ``?query``; strip query so secret query values never enter path.
    raw_path_only = parsed.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
    if query_binding is None:
        return None
    headers_binding: list[tuple[Any, ...]] = []
    for name, template in sorted((connection.get("headers") or {}).items(), key=lambda item: str(item[0]).lower()):
        bound = _bind_header(str(name), template, _resolve(template)[0])
        if bound is None:
            return None
        headers_binding.append(bound)
    material = {
        "transports": list(transports),
        "scheme": parsed.scheme.lower(),
        "host": host.lower(),
        "port": port or (443 if parsed.scheme.lower() == "https" else 80),
        "path": raw_path_only,
        "has_userinfo": parts.username is not None or parts.password is not None,
        "query": query_binding,
        "headers": headers_binding,
        "url_references": sanitize.raw_references(str(connection.get("url") or "")),
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:16]


def _describe_probe(view: dict[str, Any], connection: dict[str, Any]) -> None:
    """Say in the listing whether and how a remote server could be probed, and with what approval."""
    transports = _TRANSPORTS.get(str(connection.get("transport")), ())
    if not transports:
        return
    if _headers_problem(connection.get("headers") or {}):
        return
    url, _, absent = _resolved(connection)
    if url is not None and (view.get("url") or {}).get("references"):
        # Where the variables send it, shown as any address is: origin and an ordinary path.
        view["url"]["resolved"] = sanitize.sanitize_url(url)
    if url is None or absent or _url_problem(url):
        return
    token = approval_token(transports, url, connection)
    if token is not None:
        view["probe_token"] = token
        view["probe_transports"] = list(transports)
