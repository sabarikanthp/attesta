from __future__ import annotations

import os

from attesta.frameworks import catalog

INTERVALS = {"off": 0, "1h": 60, "6h": 360, "24h": 1440}
AUTO_FIX = ("ask", "safe")


def defaults() -> dict:
    return {"frameworks": ["soc2"], "scan_every": "1h", "auto_fix": "ask", "notify_email": "", "github_repo": "",
            "model_id": os.environ.get("ATTESTA_MODEL_ID", ""), "max_tokens_per_scan": 60000, "setup_complete": False}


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
        clean[k] = v
    return clean


def save(store, patch: dict) -> dict:
    new = {**load(store), **validate(patch)}
    store.put("SETTINGS", "current", new)
    return new
