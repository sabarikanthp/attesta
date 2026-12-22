"""Scanner Lambda logic: the daily asset scan, match-triggered checks and re-checks.

Everything that touches an asset goes through scope.probeable() first. A tool failure is never read as
"nothing found": assets whose checks failed are not counted as scanned, so their findings stay open.
"""
from __future__ import annotations

import dataclasses
import time
from typing import Callable

from attesta import settings as cfg
from attesta.agents.model import ModelOutputError
from attesta.agents.planner import plan
from attesta.agents.validator import Verdict, validate
from attesta.budget import BudgetExceeded, RunBudget
from attesta.exposure import findings as fx
from attesta.exposure.matching import match_recent, version_state
from attesta.exposure.models import Asset, Cve, Hit
from attesta.exposure.recon import discover_assets
from attesta.exposure.scope import default_resolve, probeable
from attesta.exposure.templates import TemplateIndex
from attesta.validate_ids import safe_id

MAX_VALIDATED_HITS = 30
MAX_EXPOSURE_TEMPLATES = 100
WEB_PORTS = {80, 443}
RISKY_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5984, 6379, 9200, 11211, 27017}
SG_CONTROL = "ATTESTA.EXT.OPEN_PORT"


def _verdict(hit: Hit, cve_id, bedrock, model_id, budget, guardrail) -> Verdict:
    try:
        return validate(hit, cve_id, bedrock, model_id, budget, guardrail)
    except (BudgetExceeded, ModelOutputError, Exception):  # no verdict means "could not tell", never "confirmed"
        return Verdict("inconclusive", "the validator was unavailable")


def _record_hit(store, asset: Asset, hit: Hit, v: Verdict, cve: str | None, now: int, kev: bool = False) -> str | None:
    key = cve or hit.template_id
    if v.verdict == "dismissed":  # a dismissal may keep a new finding from being raised, but it can never close an existing one
        fid = fx.external_id(asset.id, key)
        old = store.get("FINDING", safe_id(fid))
        return fid if old and old.get("status") in fx.OPEN_STATES else None
    fx.upsert(store, asset=asset, key=key, title=(f"{cve}: {hit.name}" if cve else hit.name) or hit.template_id, severity=hit.severity,
              confidence="confirmed" if v.verdict == "confirmed" else "possible",
              description=f"A check-only template matched at {hit.matched_at}.",
              why=v.reason or "A check matched.", cve=cve,
              evidence={"template_id": hit.template_id, "matched_at": hit.matched_at, "request": hit.request, "response": hit.response,
                        "validator": v.reason, "kev": kev}, now=now)
    return fx.external_id(asset.id, key)


def _world_open(sg: dict) -> list[tuple[int, int]]:
    out = []
    for p in sg.get("IpPermissions", []):
        if not ([r for r in p.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"] or
                [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]):
            continue
        if str(p.get("IpProtocol")) in ("icmp", "icmpv6", "58", "1"):
            continue
        if p.get("IpProtocol") == "-1":
            out.append((-1, -1))
        elif p.get("FromPort") is not None and p.get("ToPort") is not None:
            rng = (int(p["FromPort"]), int(p["ToPort"]))
            if rng not in {(w, w) for w in WEB_PORTS}:
                out.append(rng)
    return sorted(set(out))


def _keep_open(store, asset_ids: set[str], pick) -> set[str]:
    """Ids of already-open external findings we could not re-evaluate this run, so reconcile leaves them alone."""
    return {i["id"] for i in store.query("FINDING") if i.get("source") == "external" and i.get("asset_id") in asset_ids
            and i.get("status") in fx.OPEN_STATES and pick(i)}


def _is_port(i: dict) -> bool:
    return i.get("security_control") == SG_CONTROL


def _is_template(i: dict) -> bool:
    return not _is_port(i) and not i.get("cve")


def _open_port_findings(store, clients, scanned: dict[str, Asset], now: int) -> set[str]:
    """Flag security-group rules open to the whole internet on instances that have a public address."""
    current: set[str] = set()
    ec2 = clients("ec2")
    try:
        enis = ec2.describe_network_interfaces().get("NetworkInterfaces", [])
    except Exception:
        return _keep_open(store, {a.id for a in scanned.values()}, _is_port)
    for eni in enis:
        ip = (eni.get("Association") or {}).get("PublicIp")
        asset = scanned.get(ip or "")
        if not asset or eni.get("RequesterManaged"):
            continue
        for g in eni.get("Groups", []):
            try:
                sgs = ec2.describe_security_groups(GroupIds=[g["GroupId"]]).get("SecurityGroups", [])
            except Exception:
                current |= _keep_open(store, {asset.id}, _is_port)
                continue
            for sg in sgs:
                for lo, hi in _world_open(sg):
                    everything = (lo, hi) == (-1, -1)
                    sev = "CRITICAL" if everything else ("HIGH" if lo in RISKY_PORTS else "MEDIUM")
                    label = "All traffic" if everything else (f"Port {lo}" if lo == hi else f"Ports {lo}-{hi}")
                    target = dataclasses.replace(asset, source_arn=f"arn:aws:ec2:::security-group/{sg['GroupId']}")
                    key = f"open-port/{sg['GroupId']}/{lo}-{hi}"
                    fx.upsert(store, asset=target, key=key, title=f"{label} is open to the whole internet on {asset.host}", severity=sev,
                              confidence="confirmed", description=f"Security group {sg['GroupId']} allows {label.lower()} from any address.",
                              why="Anyone on the internet can reach this service, which makes it a common way in.",
                              cve=None, evidence={"security_group": sg["GroupId"], "from_port": lo, "to_port": hi},
                              target_ports=(lo, hi), security_control=SG_CONTROL, now=now)
                    current.add(fx.external_id(asset.id, key))
    return current


def _refresh_cve_findings(store, scanned: dict[str, Asset], now: int) -> set[str]:
    """CVE findings are not produced by the daily checks, so reconcile must not resolve them.

    A "possible" one is settled here when the fresh fingerprint puts the version outside every affected range;
    a confirmed one only closes through a re-check or when its asset disappears.
    """
    keep: set[str] = set()
    for item in store.query("FINDING"):
        if item.get("source") != "external" or not item.get("cve") or item.get("asset_id") not in scanned:
            continue
        if item.get("status") in fx.OPEN_STATES and item.get("confidence") == "possible":
            cd = store.get("CVE", item["cve"])
            product = (item.get("evidence") or {}).get("product")
            if cd and product:
                state, _ = version_state(Cve.from_dict(cd), scanned[item["asset_id"]], product)
                if state is False:
                    item["status"] = "resolved"
                    item.pop("accepted", None)
                    fx.event(item, "resolved", "the detected version is now outside the affected range", now)
                    store.put("FINDING", safe_id(item["id"]), item)
                    continue
        keep.add(item["id"])
    return keep


def run_daily(store, clients, runner, index: TemplateIndex, bedrock, now: int, resolve: Callable = default_resolve,
              guardrail=None, invoke_scanner=None, notify=None, max_seconds: int = 780,
              clock: Callable[[], float] = time.monotonic) -> dict:
    s = cfg.load(store)
    if not s["external_scan"]:
        return {"skipped": True, "reason": "external scan is off"}
    store.put("TEMPLATES", "index", {"cve": index.cve, "t": now})
    unreadable: set[str] = set()
    discovered = discover_assets(clients, now, unreadable)
    known = {d["id"]: d for d in store.query("ASSET")}
    keep = set()
    assets: list[Asset] = []
    for a in discovered:
        old = known.get(a.id) or {}
        a = dataclasses.replace(a, fingerprint=old.get("fingerprint"), last_scanned=old.get("last_scanned", 0))
        store.put("ASSET", a.id, a.to_dict())
        assets.append(a)
        keep.add(a.id)
    for aid, d in known.items():
        if aid not in keep and not d.get("gone") and d.get("kind") not in unreadable:  # a failed listing is not a vanished asset
            store.put("ASSET", aid, {**d, "gone": True})

    confirmed, skipped, todo = set(s["confirmed_assets"]), [], []
    for a in sorted(assets, key=lambda x: x.last_scanned):
        ok, why = probeable(a, confirmed, resolve)
        if not ok:
            skipped.append({"host": a.host, "reason": why})
        elif len(todo) < int(s["max_assets_per_run"]):
            todo.append(a)

    budget = RunBudget(int(s["max_tokens_per_scan"]), MAX_VALIDATED_HITS + 5)
    scanned: dict[str, Asset] = {}
    current: set[str] = set()
    validated = 0
    start = clock()
    for a in todo:
        if clock() - start > 0.8 * max_seconds:  # out of time: finish up with what was scanned; the rest waits for the next run
            skipped.append({"host": a.host, "reason": "ran out of time; checked again next run"})
            continue
        fp = runner.fingerprint(a.host)
        ok = not runner.failed and bool((fp or {}).get("ports"))  # no open web port: down, blocked or filtered, so we cannot say it is clean
        hits = runner.check(a.host, index.exposure[:MAX_EXPOSURE_TEMPLATES]) if (ok and index.exposure) else []
        ok = ok and not runner.failed
        if not ok:
            skipped.append({"host": a.host, "reason": "the check tool failed; findings for this asset were left as they are"})
            continue
        a = dataclasses.replace(a, fingerprint=fp, last_scanned=now)
        store.put("ASSET", a.id, a.to_dict())
        scanned[a.host] = a
        for hit in hits:
            if validated >= MAX_VALIDATED_HITS:
                v = Verdict("inconclusive", "too many results this run to review all of them")
            else:
                validated += 1
                v = _verdict(hit, None, bedrock, s["model_id"], budget, guardrail)
            fid = _record_hit(store, a, hit, v, None, now)
            if fid:
                current.add(fid)
    current |= _open_port_findings(store, clients, scanned, now)
    if not index.exposure:  # no templates loaded: nothing was checked, so nothing may be called gone
        current |= _keep_open(store, {a.id for a in scanned.values()}, _is_template)
    fx.expire_accepted(store, now)
    current |= _refresh_cve_findings(store, {a.id: a for a in scanned.values()}, now)
    fx.reconcile(store, {a.id for a in scanned.values()}, current, now)
    live = [i for i in store.query("FINDING") if i.get("source") == "external" and i.get("status") not in ("resolved", "accepted")]
    store.put("XSCAN", f"{now:012d}", {"t": now, "open": len(live), "confirmed": sum(1 for i in live if i.get("confidence") == "confirmed"),
                                       "possible": sum(1 for i in live if i.get("confidence") == "possible")})
    matched = match_recent(store, bedrock, invoke_scanner or (lambda pairs: None), notify, now, guardrail) if scanned else {}
    return {"assets": len(assets), "scanned": len(scanned), "skipped": skipped, "findings": len(current), "matching": matched}


STALE_AFTER = 36 * 3600  # an address released since the last discovery could belong to someone else


def _stale(asset: Asset, now: int) -> bool:
    return now - asset.last_seen > STALE_AFTER


def run_matches(store, pairs: list[dict], runner, bedrock, now: int, resolve: Callable = default_resolve, guardrail=None,
                max_seconds: int = 780, clock: Callable[[], float] = time.monotonic, allowed: set[str] | None = None) -> dict:
    s = cfg.load(store)
    confirmed = set(s["confirmed_assets"])
    budget = RunBudget(int(s["max_tokens_per_scan"]), MAX_VALIDATED_HITS * 2)
    start, checked, found, skipped, deferred = clock(), 0, 0, [], []
    for i, pair in enumerate(pairs):
        if clock() - start > 0.8 * max_seconds:
            deferred = pairs[i:]
            break
        ad, cd = store.get("ASSET", pair.get("asset_id", "")), store.get("CVE", pair.get("cve", ""))
        if not ad or not cd or ad.get("gone"):
            continue
        asset, cve = Asset.from_dict(ad), Cve.from_dict(cd)
        if _stale(asset, now):
            skipped.append({"host": asset.host, "reason": "not seen by the last discovery; waiting for the next daily run"})
            continue
        ok, why = probeable(asset, confirmed, resolve)
        if not ok:
            skipped.append({"host": asset.host, "reason": why})
            continue
        listed = [t for t in pair.get("templates", []) if isinstance(t, str) and (allowed is None or t in allowed)]
        try:
            chosen = plan(asset, cve, listed, bedrock, s["model_id"], budget, guardrail)
        except (BudgetExceeded, ModelOutputError, Exception):
            chosen = listed[:3]  # planner unavailable: fall back to the allowlisted ids, never to free text
        if not chosen:
            continue
        hits = runner.check(asset.host, chosen)
        checked += 1
        for hit in hits:
            if _record_hit(store, asset, hit, _verdict(hit, cve.id, bedrock, s["model_id"], budget, guardrail), cve.id, now, cve.kev):
                found += 1
    return {"checked": checked, "findings": found, "skipped": skipped, "deferred": deferred}


def recheck_external(store, runner, item: dict, now: int, resolve: Callable = default_resolve) -> bool | None:
    """True: no longer present. False: still present. None: could not check."""
    ad = store.get("ASSET", item.get("asset_id", ""))
    if ad is None or ad.get("gone"):
        return True
    asset = Asset.from_dict(ad)
    ok, _ = probeable(asset, set(cfg.load(store)["confirmed_assets"]), resolve)
    if not ok or _stale(asset, now):
        return None
    evidence = item.get("evidence") or {}
    cve_id = item.get("cve")
    ids = [evidence["template_id"]] if evidence.get("template_id") else \
        ((store.get("TEMPLATES", "index") or {}).get("cve", {}).get(cve_id or "", []))
    if ids:
        up = runner.fingerprint(asset.host)  # an unreachable host looks the same as a fixed one unless we ask first
        if runner.failed or not (up or {}).get("ports"):
            return None
        hits = runner.check(asset.host, ids[:3])
        return None if runner.failed else not hits
    cd = store.get("CVE", cve_id or "")
    if not cd or not evidence.get("product"):
        return None
    fp = runner.fingerprint(asset.host)
    if runner.failed:
        return None
    asset = dataclasses.replace(asset, fingerprint=fp, last_scanned=now)
    store.put("ASSET", asset.id, asset.to_dict())
    state, _version = version_state(Cve.from_dict(cd), asset, evidence["product"])
    return True if state is False else (False if state is True else None)
