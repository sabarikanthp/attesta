from __future__ import annotations

from attesta.models import Finding

FILTERS = {
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [
        {"Value": "NEW", "Comparison": "EQUALS"},
        {"Value": "NOTIFIED", "Comparison": "EQUALS"},
    ],
}


def _normalize(f: dict) -> Finding:
    res = (f.get("Resources") or [{}])[0]
    return Finding(
        id=f["Id"],
        title=f.get("Title", ""),
        severity=(f.get("Severity") or {}).get("Label", "INFORMATIONAL"),
        resource_arn=res.get("Id"),
        resource_type=res.get("Type", "Unknown"),
        control_ids=tuple((f.get("Compliance") or {}).get("RelatedRequirements", [])),
        description=f.get("Description", ""),
    )


def fetch_findings(client, max_findings: int = 500) -> list[Finding]:
    out: list[Finding] = []
    pages = client.get_paginator("get_findings").paginate(Filters=FILTERS, PaginationConfig={"PageSize": 100})
    for page in pages:
        for f in page.get("Findings", []):
            out.append(_normalize(f))
            if len(out) >= max_findings:
                return out
    return out
