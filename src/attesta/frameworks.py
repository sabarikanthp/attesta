from __future__ import annotations

import json
from importlib import resources


def catalog() -> dict[str, dict]:
    return json.loads(resources.files("attesta.data").joinpath("frameworks.json").read_text("utf-8"))


def standards_for(frameworks: list[str]) -> set[str]:
    cat = catalog()
    return {s for f in frameworks if f in cat for s in cat[f]["standards"]}


def in_scope(finding_standards: tuple[str, ...], frameworks: list[str]) -> bool:
    """Findings that name no standard are kept; otherwise one must match a selected framework."""
    return not finding_standards or bool(set(finding_standards) & standards_for(frameworks))


def frameworks_of(finding_standards: tuple[str, ...], frameworks: list[str]) -> list[str]:
    cat = catalog()
    return [f for f in frameworks if f in cat and (not finding_standards or set(cat[f]["standards"]) & set(finding_standards))]
