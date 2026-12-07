from __future__ import annotations

from pathlib import Path

from attesta.agents.model import data_block, invoke_json
from attesta.models import Classification, Finding, Proposal
from attesta.remediation.modes import available_modes
from attesta.remediation.script_check import GUARD, validate_script

SYSTEM = (
    "You are a cloud remediation engineer. Return JSON: "
    '{"manual":{"steps":[str],"verify":str},"script":{"body":str,"rollback":str},'
    '"terraform":{"diff":str,"variant":"fix|revert|adopt|import"}}. '
    "Script format is strict: line 1 `set -euo pipefail`; line 2 exactly this guard: " + GUARD + " ; then ONLY lines of the form "
    '`run aws <service> <operation> --flag "literal value"`. No variables, no echo, no if, no pipes, no line continuations. '
    "Rollback uses the same format. If the fix needs more than that, omit the script. "
    "Omit modes you cannot do safely. Be concise: at most 6 manual steps, no markdown fences."
)


def propose(finding: Finding, c: Classification, repo_provided: bool, client, model_id, budget,
            runner=None, workdir: Path | None = None, guardrail=None) -> tuple[list[Proposal], list[str]]:
    modes = available_modes(c, repo_provided)
    item = dict(id=finding.id, title=finding.title, resource=finding.resource_arn, type=finding.resource_type,
                description=finding.description, classification=str(c), modes=list(modes))
    out = invoke_json(client, model_id, SYSTEM, "Propose fixes.\n" + data_block([item]), budget, guardrail)
    props: list[Proposal] = []
    notes: list[str] = []
    m = out.get("manual")
    if "manual" in modes and m:
        steps = "\n".join(f"{i}. {s}" for i, s in enumerate(m.get("steps", []), 1))
        props.append(Proposal(finding.id, "manual", f"{steps}\n\nVerify: {m.get('verify', '')}"))
    s = out.get("script")
    if "script" in modes and s:
        problems = validate_script(s.get("body", ""))
        if not s.get("rollback"):
            problems.append("script proposal requires rollback")
        if problems:
            notes.append(f"script dropped for {finding.id}: {'; '.join(problems)}")
        else:
            props.append(Proposal(finding.id, "script", s["body"], rollback=s["rollback"]))
    t = out.get("terraform")
    if "terraform" in modes and t and runner and workdir:
        res = runner.validate_and_plan(workdir, t.get("diff", ""))
        if res.ok:
            props.append(Proposal(finding.id, "terraform", t["diff"], plan_summary=res.summary, variant=t.get("variant")))
        else:
            notes.append(f"terraform dropped for {finding.id}: {res.summary}")
    return props, notes
