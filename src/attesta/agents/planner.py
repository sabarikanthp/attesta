"""Planner agent: picks which check-only templates to run for one asset. It can only choose from an allowlist."""
from __future__ import annotations

from attesta.agents.model import data_block, invoke_json
from attesta.exposure.models import Asset, Cve

MAX_TEMPLATES = 3
SYSTEM = (
    "You plan safe, read-only checks. From the available template ids, choose at most three that test whether this one asset "
    'is affected by this one vulnerability. Return {"templates":[str]}. Choose only from the available ids; return an empty list if none fit.'
)


def plan(asset: Asset, cve: Cve, available: list[str], client, model_id: str, budget, guardrail=None) -> list[str]:
    if not available:
        return []
    items = [dict(kind="asset", host=asset.host, software=(asset.fingerprint or {}).get("software", [])),
             dict(kind="vulnerability", id=cve.id, summary=cve.summary), dict(kind="available", templates=list(available))]
    out = invoke_json(client, model_id, SYSTEM, "Choose templates.\n" + data_block(items), budget, guardrail)
    allowed, chosen = set(available), []
    for t in out.get("templates", []) if isinstance(out.get("templates"), list) else []:
        if isinstance(t, str) and t in allowed and t not in chosen:
            chosen.append(t)
    return chosen[:MAX_TEMPLATES]
