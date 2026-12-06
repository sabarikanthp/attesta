"""Pipeline steps shared by the CLI (local run) and the Lambda handlers."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from attesta.agents.evidence import draft_evidence
from attesta.agents.fix import propose
from attesta.agents.triage import triage
from attesta.agents.model import ModelOutputError
from attesta.approval import parse_decisions
from attesta.budget import BudgetExceeded, RunBudget
from attesta.classify import classify, load_drift, load_state_index
from attesta.delivery.github_pr import open_pull_request
from attesta.collect.securityhub import fetch_findings
from attesta.report import RunRecord


def load_terraform(repo: Path | None):
    if not repo:
        return {}, set()
    sf, pf = repo / "terraform.tfstate", repo / "plan.json"
    state = load_state_index(json.loads(sf.read_text("utf-8"))) if sf.exists() else {}
    drift = load_drift(json.loads(pf.read_text("utf-8"))) if pf.exists() else set()
    return state, drift


def run_local(session, *, repo: Path | None, framework: str, default_mode: str | None, model_id: str,
              approve, max_tokens=60000, max_steps=40, top_n=5, say=print, runner=None, github=None, github_repo=None) -> RunRecord:
    """approve(ranked, proposals) -> decisions payload dict. Nothing is delivered without it."""
    budget = RunBudget(max_tokens, max_steps)
    run = RunRecord(str(uuid.uuid4())[:8], "failed", framework, model_id)
    bedrock = session.client("bedrock-runtime")
    try:
        say("collecting findings")
        run.findings = fetch_findings(session.client("securityhub"))
        state, drift = load_terraform(repo)
        run.classes = {f.id: classify(f, state, drift, repo is not None) for f in run.findings}
        say(f"triaging {len(run.findings)} findings")
        run.ranked = triage(run.findings, run.classes, bedrock, model_id, budget, top_n)
        by_id = {f.id: f for f in run.findings}
        for r in run.ranked:
            say(f"proposing fix {r.rank}/{len(run.ranked)}")
            try:
                props, notes = propose(by_id[r.finding_id], run.classes[r.finding_id], repo is not None,
                                       bedrock, model_id, budget, runner, repo)
            except ModelOutputError as e:
                props, notes = [], [f"fix skipped for {r.finding_id}: {e}"]
            run.proposals[r.finding_id] = props
            run.notes += notes
        payload = approve(run.ranked, run.proposals)
        run.decisions = parse_decisions(payload, run.ranked, run.proposals, default_mode)
        if not run.decisions:
            run.status = "rejected"
        else:
            if github and github_repo:
                for fid, mode in run.decisions.items():
                    prop = next(p for p in run.proposals[fid] if p.mode == mode)
                    url = open_pull_request(github, github_repo, by_id[fid], prop)
                    if url:
                        run.deliveries[fid] = url
                        say(f"opened {url}")
            items = [(by_id[f], run.deliveries.get(f)) for f in run.decisions]
            run.evidence = draft_evidence(items, framework, bedrock, model_id, budget)
            run.status = "completed"
    except BudgetExceeded as e:
        run.status, run.notes = "budget_exceeded", run.notes + [str(e)]
    except Exception as e:  # keep the report even on failure
        run.status, run.notes = "failed", run.notes + [f"{type(e).__name__}: {e}"]
    run.budget = budget.to_dict()
    return run
