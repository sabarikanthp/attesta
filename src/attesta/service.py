"""Application logic behind the web UI: scans, findings, guides, resolution, re-check, evidence."""
from __future__ import annotations

import dataclasses
import json
import os
import time

from attesta import remediators, settings as cfg
from attesta.agents.evidence import controls, draft_evidence
from attesta.agents.fix import propose
from attesta.agents.model import ModelOutputError
from attesta.agents.triage import triage
from attesta.budget import BudgetExceeded, RunBudget
from attesta.collect.securityhub import fetch_findings
from attesta.exposure import findings as exposure_findings
from attesta.frameworks import frameworks_of, in_scope
from attesta.models import Classification, Finding
from attesta.validate_ids import safe_id

def _guard():
    gid = os.environ.get("GUARDRAIL_ID")
    return {"guardrailIdentifier": gid, "guardrailVersion": os.environ.get("GUARDRAIL_VERSION", "DRAFT")} if gid else None


SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]


class Clients:
    def __init__(self, session=None):
        import boto3
        self.s = session or boto3.Session()
        self._c = {}

    def __call__(self, name):
        if name not in self._c:
            self._c[name] = self.s.client(name)
        return self._c[name]


def now() -> int:
    return int(time.time())


def _event(item, name, detail=""):
    item.setdefault("history", []).append({"t": now(), "event": name, "detail": detail})


def to_finding(item: dict) -> Finding:
    f = {k: item[k] for k in (x.name for x in dataclasses.fields(Finding)) if k in item}
    for k in ("control_ids", "standards", "target_ports"):
        f[k] = tuple(f.get(k, ()))
    return Finding(**f)


def public(item: dict) -> dict:
    out = {k: v for k, v in item.items() if k != "history"}
    out["key"] = safe_id(item["id"])
    out.setdefault("source", "securityhub")
    out["history"] = item.get("history", [])[-12:]
    out["auto_fix_available"] = remediators.supported(to_finding(item))
    out["auto_fix_preview"] = remediators.preview(to_finding(item))
    return out


def list_findings(store, status=None, severity=None, framework=None, source=None) -> list[dict]:
    rows = [public(i) for i in store.query("FINDING")]
    if source:
        rows = [r for r in rows if r["source"] == source]
    if status:
        rows = [r for r in rows if r["status"] == status]
    if severity:
        rows = [r for r in rows if r["severity"] == severity]
    if framework:
        rows = [r for r in rows if framework in r.get("frameworks", [])]
    rows.sort(key=lambda r: (SEV.index(r["severity"]) if r["severity"] in SEV else 9, r.get("priority", 999)))
    return rows


def _external_summary(rows: list[dict]) -> dict:
    live = [r for r in rows if r["status"] not in ("resolved", "accepted")]
    return {"open": len(live), "confirmed": sum(1 for r in live if r.get("confidence") == "confirmed"),
            "possible": sum(1 for r in live if r.get("confidence") == "possible"),
            "kev_open": sum(1 for r in live if (r.get("evidence") or {}).get("kev")),
            "accepted": sum(1 for r in rows if r["status"] == "accepted")}


def summary(store) -> dict:
    everything = store.query("FINDING")
    rows = [r for r in everything if r.get("source") != "external"]  # compliance counts stay Security Hub only
    open_ = [r for r in rows if r["status"] != "resolved"]
    by_sev = {s: sum(1 for r in open_ if r["severity"] == s) for s in SEV}
    fw: dict[str, int] = {}
    for r in open_:
        for f in r.get("frameworks", []):
            fw[f] = fw.get(f, 0) + 1
    return {"open": len(open_), "resolved": len(rows) - len(open_), "awaiting_check": sum(1 for r in open_ if r["status"] == "awaiting_check"),
            "by_severity": by_sev, "by_framework": fw, "history": store.query("SCAN")[-30:],
            "external": _external_summary([r for r in everything if r.get("source") == "external"])}


def run_scan(store, clients, notify=None, force=False, actions=None) -> dict:
    s = cfg.load(store)
    last = (store.query("SCAN") or [{"t": 0}])[-1]["t"]
    every = cfg.INTERVALS[s["scan_every"]]
    if not force and (not every or now() - last < every * 60 - 300):
        return {"skipped": True}
    budget = RunBudget(int(s["max_tokens_per_scan"]), 30)
    found = [f for f in fetch_findings(clients("securityhub"), 500) if in_scope(f.standards, s["frameworks"])]
    existing = {i["id"]: i for i in store.query("FINDING") if i.get("source") != "external"}  # external findings have their own scans
    seen, new = set(), []
    for f in found:
        seen.add(f.id)
        item = existing.get(f.id)
        fws = frameworks_of(f.standards, s["frameworks"])
        if item is None:
            item = {**dataclasses.asdict(f), "status": "open", "first_seen": now(), "frameworks": fws, "history": []}
            _event(item, "detected")
            new.append(f)
        elif item["status"] == "resolved":
            item["status"] = "open"
            _event(item, "reappeared", "Security Hub reports this again")
        item.update(last_seen=now(), frameworks=fws, severity=f.severity, description=f.description)
        existing[f.id] = item
    for fid, item in existing.items():
        if fid not in seen and item["status"] != "resolved":
            item["status"] = "resolved"
            _event(item, "resolved", "no longer reported by Security Hub")
    note = ""
    try:
        todo = sorted(new, key=lambda f: SEV.index(f.severity) if f.severity in SEV else 9)[:25]
        bedrock = clients("bedrock-runtime")
        for r in triage(todo, {f.id: Classification.UNMANAGED for f in todo}, bedrock, s["model_id"], budget, 25, _guard()):
            existing[r.finding_id].update(priority=r.rank, why=r.reason)
    except (BudgetExceeded, ModelOutputError, Exception) as e:  # keep scanning even if the model step fails
        note = f"ranking skipped: {type(e).__name__}"
    fixed = []
    if s["auto_fix"] == "safe":
        for item in existing.values():
            if item["status"] == "open" and item["id"] in {f.id for f in new} and remediators.supported(to_finding(item)):
                try:
                    resolve(store, clients, item["id"], "auto", actions=actions, _item=item)
                    fixed.append(item["id"])
                except Exception as e:
                    _event(item, "auto_fix_failed", str(e)[:200])
    for item in existing.values():
        store.put("FINDING", safe_id(item["id"]), item)
    open_ = [i for i in existing.values() if i["status"] != "resolved"]
    rec = {"t": now(), "open": len(open_), "new": len(new), "auto_fixed": len(fixed), "note": note,
           "by_severity": {x: sum(1 for i in open_ if i["severity"] == x) for x in SEV}}
    store.put("SCAN", f"{rec['t']:012d}", rec)
    urgent = [f for f in new if f.severity in ("CRITICAL", "HIGH")]
    if urgent and notify:
        notify(f"{len(urgent)} new high-risk finding(s)", "\n".join(f"- {f.severity}: {f.title}" for f in urgent[:20]))
    return rec


def get_item(store, fid):
    item = store.get("FINDING", fid)
    if not item:
        raise ValueError("finding not found")
    return item


def build_guide(store, clients, fid) -> dict:
    item = get_item(store, fid)
    if not item.get("guide"):
        s = cfg.load(store)
        props, notes = propose(to_finding(item), Classification.UNMANAGED, False, clients("bedrock-runtime"), s["model_id"],
                               RunBudget(int(s["max_tokens_per_scan"]), 6), guardrail=_guard())
        item["guide"] = {"options": [{"mode": p.mode, "body": p.body, "rollback": p.rollback} for p in props], "notes": notes}
        store.put("FINDING", fid, item)
    return public(item)


def resolve(store, clients, fid, mode, actions=None, _item=None, reason: str = "", days: int = 30) -> dict:
    """mode: auto | manual | script | pr | accept. Only auto changes AWS, and only through a vetted fixer."""
    item = _item or get_item(store, fid)
    f = to_finding(item)
    if mode == "auto":
        if not remediators.supported(f):
            raise ValueError("no safe automatic fix exists for this finding")
        res = actions({"action": "apply_fix", "finding": dataclasses.asdict(f)}) if actions else remediators.apply(f, clients)
        item["fix_result"] = res
        _event(item, "auto_fix", res.get("summary", ""))
        item["status"] = "awaiting_check"
    elif mode in ("manual", "script"):
        _event(item, f"marked_done_{mode}", "waiting for re-check")
        item["status"] = "awaiting_check"
    elif mode == "accept":
        if item.get("source") != "external":
            raise ValueError("only outside-view findings can be accepted; compliance findings come from Security Hub")
        exposure_findings.accept(item, reason, days, now())
    elif mode == "pr":
        opt = next((o for o in (item.get("guide") or {}).get("options", []) if o["mode"] in ("script", "manual")), None)
        if not opt:
            raise ValueError("generate the fix guide first")
        res = actions({"action": "open_pr", "finding": dataclasses.asdict(f), "mode": opt["mode"], "body": opt["body"], "rollback": opt.get("rollback")})
        item["pr_url"] = res["url"]
        _event(item, "pull_request", res["url"])
    else:
        raise ValueError("unknown mode")
    if not _item:
        store.put("FINDING", fid, item)
    return public(item)


def recheck(store, clients, fid, actions=None, external_check=None) -> dict:
    item = get_item(store, fid)
    f = to_finding(item)
    ok = None
    try:
        ok = remediators.verify(f, clients)
    except Exception as e:
        _event(item, "check_error", str(e)[:200])
    if ok is None and item.get("source") == "external":  # re-run the original check, never ask Security Hub about it
        try:
            ok = external_check(item) if external_check else None
        except Exception as e:
            _event(item, "check_error", str(e)[:200])
    elif ok is None:  # no direct check: ask Security Hub, and ask AWS Config to re-evaluate
        if actions and f.config_rule:
            try:
                actions({"action": "reevaluate", "rule": f.config_rule})
            except Exception:
                pass
        sh = clients("securityhub").get_findings(Filters={"Id": [{"Value": f.id, "Comparison": "EQUALS"}]}).get("Findings", [])
        passed = bool(sh) and (sh[0].get("Compliance", {}).get("Status") == "PASSED" or sh[0].get("RecordState") == "ARCHIVED")
        ok = True if passed else (False if sh else None)
        item["check_note"] = "Security Hub can take up to a day to re-evaluate. Check again later." if not ok else ""
    if ok:
        item["status"] = "resolved"
        _event(item, "verified", "check passed")
    else:
        item["status"] = item["status"] if item["status"] in ("awaiting_check", "accepted") else "open"
        _event(item, "check_failed", "still failing" if ok is False else "no result yet")
    store.put("FINDING", fid, item)
    return public(item)


def evidence(store, clients, framework):
    s = cfg.load(store)
    rows = [to_finding(i) for i in store.query("FINDING") if framework in i.get("frameworks", [])]
    refs = {i["id"]: i.get("pr_url") for i in store.query("FINDING")}
    entries = draft_evidence([(f, refs.get(f.id)) for f in rows[:40]], framework, clients("bedrock-runtime"), s["model_id"],
                             RunBudget(int(s["max_tokens_per_scan"]), 4), _guard())
    return {"framework": framework, "controls": controls(framework), "entries": [dataclasses.asdict(e) for e in entries]}
