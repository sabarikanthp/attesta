"""Read models and small writes behind the exposure pages of the web app."""
from __future__ import annotations

from attesta import settings as cfg
from attesta.exposure.models import Asset, Cve

STALE_AFTER = 3 * 3600  # feeds are polled hourly; three missed hours is worth a warning
FEEDS = ("kev", "nvd", "epss")
ID_PATTERN = r"[0-9a-f]{24}"


def _external(store) -> list[dict]:
    return [i for i in store.query("FINDING") if i.get("source") == "external"]


def exposure(store, now: int) -> dict:
    from attesta.service import _external_summary
    assets = [a for a in store.query("ASSET") if not a.get("gone")]
    by_kind: dict[str, int] = {}
    for a in assets:
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1
    feeds = {}
    for name in FEEDS:
        f = store.get("FEED", name) or {}
        last = f.get("last_success", 0)
        feeds[name] = {"last_success": last, "last_error": f.get("last_error", ""), "count": f.get("count", 0),
                       "stale": not last or now - last > STALE_AFTER}
    return {"enabled": cfg.load(store)["external_scan"], "summary": _external_summary(_external(store)),
            "assets": {"total": len(assets), "in_scope": sum(1 for a in assets if a["in_scope"]),
                       "unverified": sum(1 for a in assets if not a["in_scope"]), "by_kind": by_kind},
            "feeds": feeds, "last_feed_run": (store.get("FEED", "run") or {}).get("t", 0),
            "last_scan": max([a.get("last_scanned", 0) for a in assets] or [0]), "history": store.query("XSCAN")[-30:]}


def assets(store) -> list[dict]:
    confirmed = {c.lower() for c in cfg.load(store)["confirmed_assets"]}
    open_by_asset: dict[str, int] = {}
    for f in _external(store):
        if f.get("status") not in ("resolved", "accepted"):
            open_by_asset[f.get("asset_id", "")] = open_by_asset.get(f.get("asset_id", ""), 0) + 1
    out = []
    for d in store.query("ASSET"):
        if d.get("gone"):
            continue
        out.append({**Asset.from_dict(d).to_dict(), "findings": open_by_asset.get(d["id"], 0), "confirmed": d["host"].lower() in confirmed})
    return sorted(out, key=lambda a: (a["in_scope"], a["host"]))


def threats(store, limit: int = 100) -> list[dict]:
    by_cve: dict[str, list[dict]] = {}
    for f in _external(store):
        if f.get("cve") and f.get("status") != "resolved":
            by_cve.setdefault(f["cve"], []).append(f)
    out = []
    for d in store.query("CVE"):
        c = Cve.from_dict(d)
        hits = by_cve.get(c.id, [])
        outcome = "confirmed" if any(f.get("confidence") == "confirmed" for f in hits) else ("possible" if hits else "no_match")
        out.append({"id": c.id, "summary": c.summary, "kev": c.kev, "epss": c.epss, "cvss": c.cvss, "published": c.published,
                    "has_check": bool(c.template_ids), "outcome": outcome, "hosts": sorted({f.get("host", "") for f in hits})})
    out.sort(key=lambda r: (not r["kev"], -r["published"], r["id"]))
    return out[:limit]


def set_confirmed(store, asset_key: str, confirm: bool) -> dict:
    d = store.get("ASSET", asset_key)
    if not d or d.get("gone"):
        raise ValueError("unknown asset")
    if d["in_scope"]:
        raise ValueError("this asset already belongs to your account")
    current = [c for c in cfg.load(store)["confirmed_assets"] if c.lower() != d["host"].lower()]
    return cfg.save(store, {"confirmed_assets": current + [d["host"].lower()] if confirm else current})
