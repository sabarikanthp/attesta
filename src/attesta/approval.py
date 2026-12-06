from __future__ import annotations

from attesta.models import Proposal, RankedFinding


class DecisionError(Exception):
    pass


def build_approval_message(ranked: list[RankedFinding], proposals: dict[str, list[Proposal]]) -> str:
    lines = ["Attesta approval request", ""]
    for r in ranked:
        modes = ", ".join(p.mode for p in proposals.get(r.finding_id, [])) or "none"
        lines.append(f"#{r.rank} {r.finding_id}\n   why: {r.reason}\n   modes: {modes}")
    lines += ["", 'Reply with decisions JSON: {"decisions":{"<finding id>":"terraform|manual|script"}} or {"default_mode":"manual"}']
    return "\n".join(lines)


def parse_decisions(payload: dict, ranked, proposals, default_mode: str | None = None) -> dict[str, str]:
    if payload.get("rejected"):
        return {}
    ids = {r.finding_id for r in ranked}
    chosen = dict(payload.get("decisions", {}))
    for fid, mode in chosen.items():
        if fid not in ids:
            raise DecisionError(f"unknown finding {fid}")
        if mode not in {p.mode for p in proposals.get(fid, [])}:
            raise DecisionError(f"mode {mode} unavailable for {fid}")
    default = payload.get("default_mode", default_mode)
    if default:
        for fid in ids - set(chosen):
            if default in {p.mode for p in proposals.get(fid, [])}:
                chosen[fid] = default
    return chosen
