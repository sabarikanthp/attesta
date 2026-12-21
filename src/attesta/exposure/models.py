"""Types for the external exposure scan. All are plain, JSON-serialisable records."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass

from attesta.validate_ids import safe_id

ASSET_KINDS = ("cloudfront", "alb", "apigw", "eip", "route53", "s3site", "rds")


def asset_id(host: str) -> str:
    return safe_id(host.strip().lower())


@dataclass(frozen=True)
class Affected:
    product: str
    vendor: str | None
    start: str | None
    start_incl: bool
    end: str | None
    end_incl: bool

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Affected":
        return cls(**d)


@dataclass(frozen=True)
class Cve:
    id: str
    summary: str
    kev: bool
    epss: float | None
    cvss: float | None
    affected: tuple[Affected, ...]
    published: int
    template_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["affected"] = [a.to_dict() for a in self.affected]
        d["template_ids"] = list(self.template_ids)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Cve":
        return cls(**{**d, "affected": tuple(Affected.from_dict(a) for a in d.get("affected", ())),
                      "template_ids": tuple(d.get("template_ids", ()))})


@dataclass(frozen=True)
class Asset:
    id: str
    kind: str
    host: str
    ip: str | None
    source_arn: str | None
    in_scope: bool
    reason: str = ""
    fingerprint: dict | None = None
    last_seen: int = 0
    last_scanned: int = 0

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Asset":
        return cls(**{k: v for k, v in d.items() if k in {f.name for f in dataclasses.fields(cls)}})


@dataclass(frozen=True)
class Hit:
    template_id: str
    name: str
    severity: str
    matched_at: str
    request: str = ""
    response: str = ""

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)
