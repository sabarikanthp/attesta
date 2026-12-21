"""Check-only enforcement: decide which nuclei templates may ever run, and index them by CVE id.

The scanner is only ever given template ids from this module's index, never text from a model.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

BLOCKED_TAGS = {"dos", "fuzz", "intrusive", "brute-force", "bruteforce", "fileupload", "sqli", "injection", "default-login", "oast", "rfi"}
ALLOWED_PROTOCOLS = {"http", "dns", "ssl", "tcp"}
EXPOSURE_TAGS = {"exposure", "panel", "config"}
EXPOSURE_SEVERITIES = {"info", "low", "medium", "high"}
_PROTOCOL_KEYS = {"http": "http", "requests": "http", "dns": "dns", "ssl": "ssl", "tcp": "tcp", "network": "tcp", "code": "code",
                  "headless": "headless", "javascript": "javascript", "file": "file", "whois": "whois", "websocket": "websocket",
                  "flow": "flow", "workflow": "workflow", "workflows": "workflow"}
_ID_OK = re.compile(r"^[A-Za-z0-9._-]+$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_TOPKEY = re.compile(r"^([A-Za-z_-]+)\s*:", re.M)
_UNSAFE_BODY = re.compile(r"^\s+(fuzzing|attack|payloads)\s*:", re.M)
# Check-only means plain reads: no request body, and no method other than GET, HEAD or OPTIONS, in structured or raw form.
_WRITE_REQUEST = re.compile(r"""(?imx)
    ^\s*-?\s*method\s*:\s*["']?(?!(?:GET|HEAD|OPTIONS)\b)\S
  | ^\s*-?\s*body\s*:
  | ^\s*-?\s*(?:POST|PUT|DELETE|PATCH|TRACE|CONNECT)\s+\S+\s+HTTP/""")


def _tags(v) -> set[str]:
    if isinstance(v, str):
        v = re.split(r"[,\s]+", v.strip("[] "))
    return {str(t).strip().lower() for t in (v or []) if str(t).strip()}


def _block(rest: str) -> str:
    """The indented "- item" lines that follow a bare key."""
    lines = []
    for line in rest.split("\n")[1:]:
        if re.match(r"^\s+-\s*\S", line):
            lines.append(line)
        else:
            break
    return "\n".join(lines)


def parse_template(text: str) -> dict | None:
    """Read just the few keys the filter needs. Returns None when the text is not a template."""
    m = re.search(r"^id:\s*(\S+)\s*$", text, re.M)
    if not m or not re.search(r"^info\s*:", text, re.M):
        return None
    tags = re.search(r"^\s+tags:[ \t]*(.*)$", text, re.M)
    listed = ""
    if tags and not tags.group(1).strip():  # block style: "tags:" then "- name" lines
        listed = ",".join(re.findall(r"^\s+-\s*(\S+)\s*$", _block(text[tags.end():]), re.M))
    sev = re.search(r"^\s+severity:\s*(\w+)", text, re.M)
    meta: dict = {"id": m.group(1).strip("\"'"), "info": {"tags": sorted(_tags((tags.group(1) if tags else "") or listed)),
                                                          "severity": sev.group(1).lower() if sev else ""}, "_text": text}
    for key in _TOPKEY.findall(text):
        if key in _PROTOCOL_KEYS:
            meta[_PROTOCOL_KEYS[key]] = []
    return meta


def safe_template(meta: dict | None) -> bool:
    if not isinstance(meta, dict) or not _ID_OK.match(str(meta.get("id", ""))):
        return False
    if _tags((meta.get("info") or {}).get("tags")) & BLOCKED_TAGS:
        return False
    protocols = {_PROTOCOL_KEYS[k] for k in meta if k in _PROTOCOL_KEYS}
    if not protocols or not protocols <= ALLOWED_PROTOCOLS:
        return False
    text = str(meta.get("_text", ""))
    return "interactsh" not in text.lower() and not _UNSAFE_BODY.search(text) and not _WRITE_REQUEST.search(text)


@dataclass
class TemplateIndex:
    cve: dict[str, list[str]] = field(default_factory=dict)
    exposure: list[str] = field(default_factory=list)


def build_index(templates_dir: Path) -> TemplateIndex:
    idx = TemplateIndex()
    root = Path(templates_dir)
    if not root.is_dir():
        return idx
    for p in sorted([*root.rglob("*.yaml"), *root.rglob("*.yml")]):
        try:
            meta = parse_template(p.read_text("utf-8", errors="replace"))
        except OSError:
            continue
        if not safe_template(meta):
            continue
        tid, info = meta["id"], meta["info"]
        if _CVE.match(tid):
            idx.cve.setdefault(tid.upper(), []).append(tid)
        elif _tags(info["tags"]) & EXPOSURE_TAGS and info["severity"] in EXPOSURE_SEVERITIES:
            idx.exposure.append(tid)
    idx.exposure = sorted(set(idx.exposure))
    return idx
