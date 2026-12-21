from __future__ import annotations

import os

from attesta.frameworks import catalog

INTERVALS = {"off": 0, "1h": 60, "6h": 360, "24h": 1440}
AUTO_FIX = ("ask", "safe")


def defaults() -> dict:
    return {"frameworks": ["soc2"], "scan_every": "1h", "auto_fix": "ask", "notify_email": "", "github_repo": "",
            "model_id": os.environ.get("ATTESTA_MODEL_ID", ""), "max_tokens_per_scan": 60000, "setup_complete": False,
            "external_scan": False, "feed_every": "1h", "kev_email": True, "external_rate": 5, "max_assets_per_run": 25,
            "feed_token_budget": 20000, "confirmed_assets": []}


def load(store) -> dict:
    return {**defaults(), **(store.get("SETTINGS", "current") or {})}


def validate(patch: dict) -> dict:
    clean, base = {}, defaults()
    for k, v in patch.items():
        if k not in base:
            continue
        if k == "frameworks":
            if not isinstance(v, list) or not v or any(f not in catalog() for f in v):
                raise ValueError("pick at least one known framework")
        elif k == "scan_every" and v not in INTERVALS:
            raise ValueError("scan_every must be one of " + ", ".join(INTERVALS))
        elif k == "auto_fix" and v not in AUTO_FIX:
            raise ValueError("auto_fix must be ask or safe")
        elif k == "github_repo" and v and v.count("/") != 1:
            raise ValueError("repository must look like owner/name")
        elif k == "notify_email" and v and "@" not in v:
            raise ValueError("enter a valid email address")
        elif k == "max_tokens_per_scan" and not (1000 <= int(v) <= 500000):
            raise ValueError("token limit out of range")
        elif k in ("external_scan", "kev_email") and not isinstance(v, bool):
            raise ValueError(f"{k} must be true or false")
        elif k == "feed_every" and v not in INTERVALS:
            raise ValueError("feed_every must be one of " + ", ".join(INTERVALS))
        elif k == "external_rate" and not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 20):
            raise ValueError("external_rate must be 1 to 20 requests per second")
        elif k == "max_assets_per_run" and not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 100):
            raise ValueError("max_assets_per_run must be 1 to 100")
        elif k == "feed_token_budget" and not (isinstance(v, int) and not isinstance(v, bool) and 1000 <= v <= 200000):
            raise ValueError("feed_token_budget out of range")
        elif k == "confirmed_assets" and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            raise ValueError("confirmed_assets must be a list of host names")
        clean[k] = v
    return clean


def save(store, patch: dict) -> dict:
    new = {**load(store), **validate(patch)}
    store.put("SETTINGS", "current", new)
    return new
