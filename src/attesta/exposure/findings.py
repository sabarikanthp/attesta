"""External findings: stored as ordinary FINDING items (source "external") so the issue flow is shared."""
from __future__ import annotations

from typing import Literal

from attesta.exposure.models import Asset
from attesta.validate_ids import safe_id

DAY = 86400
OPEN_STATES = ("open", "awaiting_check", "accepted")
_SEVERITY = {"info": "INFORMATIONAL", "informational": "INFORMATIONAL", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}


def external_id(asset_id: str, key: str) -> str:
    return f"ext/{asset_id}/{key}"


def normalize_severity(s: str) -> str:
    return _SEVERITY.get(str(s).lower(), "MEDIUM")


def _event(item: dict, name: str, detail: str, now: int) -> None:
    item.setdefault("history", []).append({"t": now, "event": name, "detail": detail})


def upsert(store, *, asset: Asset, key: str, title: str, severity: str, confidence: Literal["confirmed", "possible"],
           description: str, why: str, cve: str | None, evidence: dict, target_ports: tuple[int, ...] = (),
           security_control: str = "", now: int) -> dict:
    fid = external_id(asset.id, key)
    item = store.get("FINDING", safe_id(fid))
    fresh = dict(title=title, severity=normalize_severity(severity), description=description, why=why, cve=cve, evidence=evidence,
                 target_ports=list(target_ports), security_control=security_control, resource_arn=asset.source_arn,
                 resource_type=asset.kind, asset_id=asset.id, host=asset.host, last_seen=now)
    if item is None:
        item = {"id": fid, "control_ids": [], "standards": [], "config_rule": "", "status": "open", "first_seen": now,
                "frameworks": [], "history": [], "source": "external", "confidence": confidence, **fresh}
        _event(item, "detected", "possible match, could not confirm" if confidence == "possible" else "confirmed by a check", now)
    else:
        if item["status"] == "resolved":
            item["status"] = "open"
            _event(item, "reappeared", "detected again", now)
        if item.get("confidence") == "possible" and confidence == "confirmed":
            item["confidence"] = "confirmed"
            _event(item, "confirmed", "a check now confirms it", now)
        elif confidence == "possible":
            fresh.pop("evidence"), fresh.pop("why")  # never overwrite confirmed evidence with a weaker result
        item.update(fresh)
    store.put("FINDING", safe_id(fid), item)
    return item


def _asset_gone(store, asset_id: str) -> bool:
    a = store.get("ASSET", asset_id)
    return a is None or bool(a.get("gone"))


def reconcile(store, scanned_asset_ids: set[str], current_ids: set[str], now: int) -> list[str]:
    """Resolve external findings that were not seen again. Assets that were not scanned this run are left alone."""
    resolved = []
    for item in store.query("FINDING"):
        if item.get("source") != "external" or item.get("status") not in OPEN_STATES:
            continue
        aid = item.get("asset_id", "")
        if _asset_gone(store, aid):
            why = "asset no longer found"
        elif aid in scanned_asset_ids and item["id"] not in current_ids:
            why = "no longer detected"
        else:
            continue
        item["status"] = "resolved"
        item.pop("accepted", None)
        _event(item, "resolved", why, now)
        store.put("FINDING", safe_id(item["id"]), item)
        resolved.append(item["id"])
    return resolved


def accept(item: dict, reason: str, days: int, now: int) -> dict:
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("a reason is required to accept a risk")
    if not (isinstance(days, int) and not isinstance(days, bool) and 1 <= days <= 365):
        raise ValueError("choose between 1 and 365 days")
    item["status"] = "accepted"
    item["accepted"] = {"reason": reason[:500], "until": now + days * DAY}
    _event(item, "risk_accepted", f"{reason[:200]} (until day {days})", now)
    return item


def expire_accepted(store, now: int) -> list[str]:
    reopened = []
    for item in store.query("FINDING"):
        if item.get("status") == "accepted" and (item.get("accepted") or {}).get("until", 0) <= now:
            item["status"] = "open"
            item.pop("accepted", None)
            _event(item, "acceptance_expired", "the accepted-risk period ended", now)
            store.put("FINDING", safe_id(item["id"]), item)
            reopened.append(item["id"])
    return reopened
