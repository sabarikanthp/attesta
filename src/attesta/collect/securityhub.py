from __future__ import annotations

from attesta.models import Finding

FILTERS = {
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [
        {"Value": "NEW", "Comparison": "EQUALS"},
        {"Value": "NOTIFIED", "Comparison": "EQUALS"},
    ],
}


def _standards(f: dict) -> tuple[str, ...]:
    comp = f.get("Compliance") or {}
    ids = [x.get("StandardsId", "") for x in comp.get("AssociatedStandards", [])]
    if not ids and "/v/" in f.get("GeneratorId", ""):
        ids = [f["GeneratorId"]]
    return tuple(i.split("standards/")[-1].split("/v/")[0].split("aws/securityhub/")[-1] for i in ids if i)


def _config_rule(f: dict) -> str:
    pf = f.get("ProductFields") or {}
    for k, v in pf.items():
        if k.endswith("/type") and v == "AWS::Config::ConfigRule":
            return pf.get(k[:-5] + "/name", "")
    return ""


def _normalize(f: dict) -> Finding:
    res = (f.get("Resources") or [{}])[0]
    comp = f.get("Compliance") or {}
    return Finding(
        id=f["Id"],
        title=f.get("Title", ""),
        severity=(f.get("Severity") or {}).get("Label", "INFORMATIONAL"),
        resource_arn=res.get("Id"),
        resource_type=res.get("Type", "Unknown"),
        control_ids=tuple(comp.get("RelatedRequirements", [])),
        description=f.get("Description", ""),
        standards=_standards(f),
        security_control=comp.get("SecurityControlId") or f.get("GeneratorId", "").rsplit("/", 1)[-1],
        config_rule=_config_rule(f),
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
