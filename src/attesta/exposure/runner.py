"""Thin, rate-limited wrapper around httpx (fingerprinting) and nuclei (check-only templates)."""
from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timezone

from attesta.exposure.models import Hit

USER_AGENT = "Attesta-Exposure-Check/1.0 (own-asset check)"
FINGERPRINT_PORTS = "80,443,8080,8443"
_ID_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HOST_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]*$")
_EXCERPT = 2000


def _check_host(host: str) -> str:
    if not _HOST_OK.fullmatch(host or ""):
        raise ValueError("unsafe host")
    return host


def build_nuclei_cmd(host: str, template_ids: list[str], rate: int, templates_dir: str) -> list[str]:
    ids = list(template_ids)
    if not ids or any(not _ID_OK.fullmatch(i) for i in ids):
        raise ValueError("template ids must be a non-empty list of plain identifiers")
    return ["nuclei", "-u", _check_host(host), "-t", templates_dir, "-id", ",".join(ids), "-rl", str(int(rate)), "-c", "5",
            "-timeout", "10", "-jsonl", "-silent", "-no-interactsh", "-duc", "-dr", "-lna", "-H", f"User-Agent: {USER_AGENT}"]


def build_httpx_cmd(host: str, rate: int) -> list[str]:
    return ["httpx", "-u", _check_host(host), "-json", "-silent", "-td", "-server", "-tls-grab", "-p", FINGERPRINT_PORTS,
            "-rl", str(int(rate)), "-timeout", "10", "-H", f"User-Agent: {USER_AGENT}"]


def _lines(out) -> list[dict]:
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    found = []
    for line in (out or "").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict):
            found.append(d)
    return found


def _split(entry: str) -> dict:
    name, _, ver = str(entry).replace("/", ":", 1).partition(":")
    return {"product": name.strip().lower(), "version": ver.strip() or None}


def _expiry(s) -> int | None:
    try:
        return int(datetime.fromisoformat(str(s).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp())
    except ValueError:
        return None


class ToolRunner:
    def __init__(self, run=subprocess.run, rate: int = 5, per_asset_timeout: int = 120, templates_dir: str = "/tmp/templates"):
        self.run, self.rate, self.timeout, self.templates_dir = run, rate, per_asset_timeout, templates_dir
        self.failed = False  # True when the latest call produced no usable result (tool missing, timed out, or errored)

    def _exec(self, cmd: list[str]) -> str:
        self.failed = False
        try:
            r = self.run(cmd, capture_output=True, text=True, timeout=self.timeout, shell=False, check=False)
            self.failed = r.returncode != 0
            return r.stdout or ""
        except subprocess.TimeoutExpired as e:
            self.failed = True
            out = e.stdout if e.stdout is not None else e.output
            return out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")
        except OSError:  # binary missing or not executable: no result, not a crash
            self.failed = True
            return ""

    def check(self, host: str, template_ids: list[str]) -> list[Hit]:
        out = self._exec(build_nuclei_cmd(host, template_ids, self.rate, self.templates_dir))
        hits = []
        for d in _lines(out):
            info = d.get("info") if isinstance(d.get("info"), dict) else {}
            if d.get("template-id"):
                hits.append(Hit(str(d["template-id"]), str(info.get("name", "")), str(info.get("severity", "info")).lower(),
                                str(d.get("matched-at", "")), str(d.get("request", ""))[:_EXCERPT], str(d.get("response", ""))[:_EXCERPT]))
        return hits

    def fingerprint(self, host: str) -> dict:
        software, ports, tls = [], set(), {"protocol": None, "expires": None}
        for d in _lines(self._exec(build_httpx_cmd(host, self.rate))):
            try:
                ports.add(int(d.get("port")))
            except (TypeError, ValueError):
                pass
            for entry in ([d["webserver"]] if d.get("webserver") else []) + [t for t in d.get("tech") or [] if isinstance(t, str)]:
                s = _split(entry)
                if s["product"] and s not in software:
                    software.append(s)
            t = d.get("tls")
            if isinstance(t, dict) and tls["protocol"] is None:
                tls = {"protocol": t.get("version"), "expires": _expiry(t.get("not_after"))}
        return {"software": software, "ports": sorted(ports), "tls": tls}
