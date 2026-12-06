from __future__ import annotations

from attesta.models import Classification, Finding


def load_state_index(state: dict) -> dict[str, str]:
    """Map resource id/arn -> terraform address. Attribute values are never kept."""
    idx: dict[str, str] = {}
    for r in state.get("resources", []):
        if r.get("mode") != "managed":
            continue
        for n, inst in enumerate(r.get("instances", [])):
            addr = f"{r['type']}.{r['name']}" + (f"[{n}]" if len(r["instances"]) > 1 else "")
            attrs = inst.get("attributes", {})
            for key in ("id", "arn"):
                if attrs.get(key):
                    idx[str(attrs[key])] = addr
    return idx


def load_drift(plan: dict) -> set[str]:
    out = set()
    for d in plan.get("resource_drift", []):
        actions = set(d.get("change", {}).get("actions", []))
        if actions & {"update", "delete"}:
            out.add(d["address"])
    return out


def classify(finding: Finding, state_index: dict[str, str], drifted: set[str], repo_provided: bool) -> Classification:
    if not repo_provided or not finding.resource_arn:
        return Classification.UNMANAGED
    key = finding.resource_arn
    addr = state_index.get(key) or state_index.get(key.rsplit(":", 1)[-1].rsplit("/", 1)[-1])
    if addr is None:
        return Classification.UNMANAGED
    return Classification.MANAGED_DRIFTED if addr in drifted else Classification.MANAGED_CODE
