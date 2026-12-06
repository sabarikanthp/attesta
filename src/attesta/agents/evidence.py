from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

from attesta.agents.model import data_block, invoke_json
from attesta.models import Finding


@dataclass(frozen=True)
class EvidenceEntry:
    control_id: str
    narrative: str
    finding_ids: tuple[str, ...]
    delivery_ref: str | None = None


def controls(framework: str) -> dict[str, str]:
    return json.loads(resources.files("attesta.data").joinpath(f"controls_{framework}.json").read_text("utf-8"))


SYSTEM = ('You draft audit evidence. Map findings to the listed control ids only. Return '
          '{"entries":[{"control_id":str,"narrative":str,"finding_ids":[str]}]}. Do not claim anything not in the data.')


def draft_evidence(items: list[tuple[Finding, str | None]], framework: str, client, model_id, budget, guardrail=None):
    if not items:
        return []
    ctrl = controls(framework)
    refs = {f.id: ref for f, ref in items}
    data = [dict(id=f.id, title=f.title, severity=f.severity, delivery=ref) for f, ref in items]
    user = f"Controls: {json.dumps(ctrl)}\n" + data_block(data)
    out = invoke_json(client, model_id, SYSTEM, user, budget, guardrail)
    entries = []
    for e in out.get("entries", []):
        ids = tuple(i for i in e.get("finding_ids", []) if i in refs)
        if e.get("control_id") in ctrl and ids:
            entries.append(EvidenceEntry(e["control_id"], str(e.get("narrative", "")), ids, refs[ids[0]]))
    return entries
