"""Hourly job: pull public feeds, then match only new, serious vulnerabilities against stored asset fingerprints.

No traffic is sent to any asset here. A plausible match either becomes a "possible" finding (no check exists)
or is queued for the scanner, which does the actual check-only probe.
"""
from __future__ import annotations

import json
import re
from typing import Callable

from attesta import settings as cfg
from attesta.agents.advisor import advise
from attesta.agents.model import ModelOutputError
from attesta.budget import BudgetExceeded, RunBudget
from attesta.exposure import findings as fx
from attesta.exposure.feeds import Http, default_http, sync_feeds
from attesta.exposure.models import Asset, Cve
from attesta.exposure.versions import is_affected, normalize_product

EPSS_MIN = 0.1
CVSS_MIN = 7.0
MAX_ADVISOR_CALLS = 20


def _guard_candidates(cve: Cve) -> bool:
    return cve.kev or (cve.epss is not None and cve.epss >= EPSS_MIN) or (cve.cvss is not None and cve.cvss >= CVSS_MIN)


def _squash(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def _software(a: Asset) -> list[dict]:
    return (a.fingerprint or {}).get("software", [])


def _prefilter(cve: Cve, a: Asset) -> bool:
    for s in _software(a):
        p = normalize_product(s.get("product", ""))
        if not p:
            continue
        if cve.affected:
            if any(normalize_product(af.product) == p and is_affected(s.get("version"), af) is not False for af in cve.affected):
                return True
        elif len(p) >= 4 and p in _squash(cve.summary):  # no product data published yet: fall back to the text
            return True
    return False


def _fp_key(a: Asset) -> str:
    return json.dumps(sorted((s.get("product", ""), s.get("version") or "") for s in _software(a)))


def _seen(store, cve: Cve, a: Asset) -> bool:
    rec = store.get("MATCH", f"{cve.id}/{a.id}")
    return bool(rec) and rec.get("fp") == _fp_key(a)


def _severity(cve: Cve) -> str:
    if cve.cvss is not None and cve.cvss >= 9:
        return "CRITICAL"
    if cve.kev or (cve.cvss is not None and cve.cvss >= 7):
        return "HIGH"
    return "MEDIUM"


def version_state(cve: Cve, a: Asset, product: str) -> tuple[bool | None, str | None]:
    """(True | None, version). False means the version is outside every affected range."""
    want = normalize_product(product)
    entries = [s for s in _software(a) if normalize_product(s.get("product", "")) == want]
    version = next((s.get("version") for s in entries if s.get("version")), None)
    ranges = [af for af in cve.affected if normalize_product(af.product) == want]
    if not ranges or not entries:  # nothing reported for this product this time: that is "unknown", not "safe"
        return None, version
    results = [is_affected(s.get("version"), af) for s in entries for af in ranges]
    if any(r is True for r in results):
        return True, version
    return (None, version) if any(r is None for r in results) else (False, version)


def _eligible_assets(store, settings) -> list[Asset]:
    confirmed = {c.lower() for c in settings["confirmed_assets"]}
    out = []
    for d in store.query("ASSET"):
        a = Asset.from_dict(d)
        if d.get("gone") or not a.fingerprint or not (a.in_scope or a.host.lower() in confirmed):
            continue
        out.append(a)
    return out


def _rank(cves: list[Cve]) -> list[Cve]:
    return sorted(cves, key=lambda c: (not c.kev, -(c.epss or 0), -(c.cvss or 0), c.id))


def _match(store, cves: list[Cve], settings, bedrock, invoke_scanner, notify, now, guardrail) -> dict:
    assets = {a.id: a for a in _eligible_assets(store, settings)}
    budget = RunBudget(int(settings["feed_token_budget"]), MAX_ADVISOR_CALLS + 2)
    pairs, kev_lines, matches, note, calls = [], [], 0, "", 0
    for cve in _rank(cves):
        cand = [a for a in assets.values() if _prefilter(cve, a) and not _seen(store, cve, a)]
        if not cand:
            continue
        if calls >= MAX_ADVISOR_CALLS:
            note = "advisor call limit reached; the rest wait for the next run"
            break
        calls += 1
        try:
            found = advise(cve, cand, bedrock, settings["model_id"], budget, guardrail)
        except BudgetExceeded:
            note = "model budget exhausted; the rest wait for the next run"
            break
        except (ModelOutputError, Exception) as e:  # one bad answer must not stop the others
            note = f"advisor skipped for {cve.id}: {type(e).__name__}"
            continue
        for a in cand:
            store.put("MATCH", f"{cve.id}/{a.id}", {"t": now, "fp": _fp_key(a)})
        for m in found:
            a = assets[m.asset_id]
            state, version = version_state(cve, a, m.product)
            if state is False:
                continue
            matches += 1
            if cve.kev:
                kev_lines.append(f"- {cve.id} may affect {a.host} ({m.product} {version or 'version not visible'})")
            if cve.template_ids:
                pairs.append({"asset_id": a.id, "cve": cve.id, "templates": list(cve.template_ids)})
                continue
            caveat = " (version not visible)" if version is None else (" (no affected-version data published yet)" if not cve.affected else "")
            fx.upsert(store, asset=a, key=cve.id, title=f"{cve.id} may affect {a.host}", severity=_severity(cve), confidence="possible",
                      description=cve.summary, why=f"{m.reason}{caveat}. No safe check exists yet, so this could not be confirmed.",
                      cve=cve.id, evidence={"product": m.product, "version": version, "reason": m.reason, "kev": cve.kev,
                                            "epss": cve.epss, "cvss": cve.cvss}, now=now)
    if pairs:
        invoke_scanner(pairs)
    if kev_lines and notify and settings["kev_email"]:
        n = len({ln.split()[1] for ln in kev_lines})
        notify(f"{n} actively exploited vulnerabilit{'y' if n == 1 else 'ies'} may affect your assets", "\n".join(kev_lines[:20]))
    return {"matches": matches, "queued": len(pairs), "note": note}


def _due(store, settings, now, force) -> str | None:
    if not settings["external_scan"]:
        return "external scan is off"
    every = cfg.INTERVALS[settings["feed_every"]]
    last = (store.get("FEED", "run") or {}).get("t", 0)
    if not force and (not every or now - last < every * 60 - 300):
        return "not due yet"
    return None


def run_feeds(store, http: Http, invoke_scanner: Callable[[list[dict]], None], notify: Callable[[str, str], None] | None,
              now: int, bedrock, guardrail=None, force: bool = False, api_key: str | None = None) -> dict:
    s = cfg.load(store)
    why = _due(store, s, now, force)
    if why:
        return {"skipped": True, "reason": why}
    templates = (store.get("TEMPLATES", "index") or {}).get("cve") or None
    res = sync_feeds(store, http, now, api_key, templates)
    store.put("FEED", "run", {"t": now})
    new = [Cve.from_dict(d) for d in (store.get("CVE", i) for i in res.new_cve_ids) if d]
    cands = [c for c in new if _guard_candidates(c)]
    out = _match(store, cands, s, bedrock, invoke_scanner, notify, now, guardrail)
    return {"new_cves": len(res.new_cve_ids), "candidates": len(cands), "feeds": res.status, **out}


def match_recent(store, bedrock, invoke_scanner, notify, now: int, guardrail=None) -> dict:
    """Re-check stored serious CVEs against the current fingerprints (used after the daily scan refreshes them)."""
    s = cfg.load(store)
    cands = [c for c in (Cve.from_dict(d) for d in store.query("CVE")) if _guard_candidates(c)]
    return _match(store, cands, s, bedrock, invoke_scanner, notify, now, guardrail)
