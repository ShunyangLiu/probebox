"""Which requests may take the way a proxy shows them, and which go straight to their address."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def is_loopback(url: str) -> bool:
    """Whether ``url`` names this machine itself, as it is written: ``localhost`` or a name under
    it, or an address in 127.0.0.0/8 or ``::1``. Nothing is looked up to find this out."""
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or address.is_unspecified or (mapped is not None and mapped.is_loopback)


def uses_proxy_settings(url: str) -> bool:
    """What to give an HTTP client as ``trust_env`` for requests to ``url``.

    A proxy is another program, and everything sent passes through it. A request to this machine
    needs none and must not go through one: the servers a scan starts are reached at 127.0.0.1,
    and where a proxy is set for the whole machine, as programs that route all of its traffic do,
    such a request would go out to that program and fail there, or come back through it carrying
    what the scan sent. Python reports that setting on Windows but not the addresses the system
    itself leaves out of it, so the usual exclusions do not save it. A request to any other
    address takes the machine's proxy settings, as other clients on it do.
    """
    return not is_loopback(url)
