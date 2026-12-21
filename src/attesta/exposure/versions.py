"""Version parsing and range matching. Unparseable versions give None (unknown), never a guess."""
from __future__ import annotations

import re

from attesta.exposure.models import Affected

_NUM = re.compile(r"^v?(\d+(?:\.\d+)*)")
_ALIASES = {
    "apache": "apache", "httpd": "apache", "http_server": "apache", "httpserver": "apache", "apachehttpserver": "apache",
    "nginx": "nginx", "openssl": "openssl", "openssh": "openssh", "iis": "iis", "tomcat": "tomcat", "apachetomcat": "tomcat",
}


def parse_version(s: str | None) -> tuple[int, ...] | None:
    if not s:
        return None
    m = _NUM.match(s.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def is_affected(version: str | None, a: Affected) -> bool | None:
    v = parse_version(version)
    if v is None:
        return None
    lo, hi = parse_version(a.start), parse_version(a.end)
    if lo is not None:
        c = _cmp(v, lo)
        if c < 0 or (c == 0 and not a.start_incl):
            return False
    if hi is not None:
        c = _cmp(v, hi)
        if c > 0 or (c == 0 and not a.end_incl):
            return False
    return True


def normalize_product(s: str) -> str:
    key = re.sub(r"[^a-z0-9]", "", (s or "").lower())
    return _ALIASES.get(key, key)
