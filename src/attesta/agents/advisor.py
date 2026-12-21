"""Advisor agent: decides which of the account's assets a newly published vulnerability could affect."""
from __future__ import annotations

from dataclasses import dataclass

from attesta.agents.model import data_block, invoke_json
from attesta.exposure.models import Asset, Cve
from attesta.exposure.versions import normalize_product

SYSTEM = (
    "You are a vulnerability analyst. Given one newly published vulnerability and the software fingerprinted on "
    "internet-facing assets, list the assets that could run the affected product in an affected version. "
    "If an asset's version is unknown, include it and say the version is not visible. Do not include assets that do not run the product. "
    'Return {"matches":[{"asset_id":str,"product":str,"reason":str}]}. Keep each reason under 200 characters.'
)


@dataclass(frozen=True)
class AdvisorMatch:
    asset_id: str
    product: str
    reason: str


def advise(cve: Cve, assets: list[Asset], client, model_id: str, budget, guardrail=None) -> list[AdvisorMatch]:
    if not assets:
        return []
    items = [dict(kind="vulnerability", **{k: v for k, v in cve.to_dict().items() if k != "template_ids"})]
    items += [dict(kind="asset", asset_id=a.id, host=a.host, software=(a.fingerprint or {}).get("software", [])) for a in assets]
    out = invoke_json(client, model_id, SYSTEM, "Which assets could be affected?\n" + data_block(items), budget, guardrail)
    products = {a.id: {normalize_product(s.get("product", "")) for s in (a.fingerprint or {}).get("software", [])} for a in assets}
    matches, seen = [], set()
    for m in out.get("matches", []) if isinstance(out.get("matches"), list) else []:
        if not isinstance(m, dict):
            continue
        aid, prod = m.get("asset_id"), str(m.get("product", ""))
        key = (aid, normalize_product(prod))
        if aid in products and key[1] in products[aid] and key not in seen:
            seen.add(key)
            matches.append(AdvisorMatch(aid, prod, str(m.get("reason", ""))[:300]))
    return matches
