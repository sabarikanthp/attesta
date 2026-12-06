from __future__ import annotations

from attesta.agents.model import data_block, invoke_json
from attesta.models import Classification, Finding, RankedFinding

SYSTEM = (
    "You are a cloud security triage analyst. Rank findings by real risk (public exposure, data "
    'sensitivity, blast radius). Return {"ranked":[{"id":str,"reason":str}]}, most urgent first.'
)


def triage(findings, classes, client, model_id, budget, top_n=10, guardrail=None) -> list[RankedFinding]:
    if not findings:
        return []
    items = [dict(id=f.id, title=f.title, severity=f.severity, type=f.resource_type,
                  resource=f.resource_arn, description=f.description,
                  classification=str(classes.get(f.id, Classification.UNMANAGED))) for f in findings]
    out = invoke_json(client, model_id, SYSTEM, "Rank these findings.\n" + data_block(items), budget, guardrail)
    known = {f.id for f in findings}
    ranked, seen = [], set()
    for e in out.get("ranked", []):
        fid = e.get("id")
        if fid in known and fid not in seen:
            seen.add(fid)
            ranked.append(RankedFinding(fid, len(ranked) + 1, str(e.get("reason", ""))))
        if len(ranked) >= top_n:
            break
    return ranked
