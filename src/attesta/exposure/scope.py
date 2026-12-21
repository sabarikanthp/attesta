"""The ownership guard: decides whether an asset may be probed. Nothing else in the scanner may skip it."""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Callable

_HOST_OK = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$|^[0-9A-Fa-f:]+$")


def is_blocked_ip(ip: str) -> bool:
    """True unless the address is globally routable. Anything unparseable is blocked."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return not a.is_global or a.is_multicast


def default_resolve(host: str) -> list[str]:
    return sorted({i[4][0] for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})


def probeable(asset, confirmed: set[str], resolve: Callable[[str], list[str]] = default_resolve) -> tuple[bool, str]:
    host = asset.host or ""
    if not _HOST_OK.fullmatch(host) or ".." in host or len(host) > 253:
        return False, "not a valid host name"
    if not asset.in_scope and host.lower() not in {c.lower() for c in confirmed}:
        return False, asset.reason or "not verified as belonging to this account"
    try:
        addrs = resolve(host)
    except Exception:
        return False, "could not resolve"
    if not addrs:
        return False, "could not resolve"
    if any(is_blocked_ip(a) for a in addrs):
        return False, "resolves to a non-public address"
    return True, ""
