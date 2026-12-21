from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class Classification(StrEnum):
    MANAGED_CODE = "managed_code"
    MANAGED_DRIFTED = "managed_drifted"
    UNMANAGED = "unmanaged"


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    resource_arn: str | None
    resource_type: str
    control_ids: tuple[str, ...] = ()
    description: str = ""
    standards: tuple[str, ...] = ()
    security_control: str = ""
    config_rule: str = ""
    target_ports: tuple[int, ...] = ()  # external findings: inclusive (from, to) range of the exposed security-group rule


@dataclass(frozen=True)
class RankedFinding:
    finding_id: str
    rank: int
    reason: str


@dataclass(frozen=True)
class Proposal:
    finding_id: str
    mode: Literal["terraform", "manual", "script"]
    body: str
    rollback: str | None = None
    plan_summary: str | None = None
    variant: str | None = None
