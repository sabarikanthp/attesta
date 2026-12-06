"""Thin Lambda entry points. Each takes the workflow state dict and returns the next one."""
from __future__ import annotations

import json
import os

import boto3

from attesta.agents.evidence import draft_evidence
from attesta.agents.fix import propose
from attesta.agents.triage import triage
from attesta.approval import build_approval_message
from attesta.budget import RunBudget
from attesta.classify import classify
from attesta.collect.securityhub import fetch_findings
from attesta.models import Classification, Finding, Proposal, RankedFinding
from attesta.report import RunRecord, render_html, render_report

MODEL = lambda: os.environ.get("ATTESTA_MODEL_ID", "")  # noqa: E731
GUARD = lambda: ({"guardrailIdentifier": os.environ["GUARDRAIL_ID"], "guardrailVersion": os.environ.get("GUARDRAIL_VERSION", "DRAFT")}  # noqa: E731
                 if os.environ.get("GUARDRAIL_ID") else None)


def _budget(e) -> RunBudget:
    return RunBudget.from_dict(e["budget"])


def _fs(e):
    return [Finding(**{**f, "control_ids": tuple(f["control_ids"])}) for f in e["findings"]]


def collect_handler(event, context):
    if "input" in event:  # the workflow passes {run_id, input}
        event = {**event["input"], "run_id": event["run_id"]}
    b = event.get("budget") or RunBudget(int(os.environ.get("MAX_TOKENS", 60000)), int(os.environ.get("MAX_STEPS", 40))).to_dict()
    fs = fetch_findings(boto3.client("securityhub"), event.get("max_findings", 200))
    classes = {f.id: str(classify(f, {}, set(), False)) for f in fs}
    return {**event, "budget": b, "findings": [f.__dict__ for f in fs], "classes": classes}


def triage_handler(event, context):
    b = _budget(event)
    cls = {k: Classification(v) for k, v in event["classes"].items()}
    ranked = triage(_fs(event), cls, boto3.client("bedrock-runtime"), MODEL(), b, event.get("top_n", 5), GUARD())
    return {**event, "ranked": [r.__dict__ for r in ranked], "budget": b.to_dict()}


def fix_handler(event, context):
    b = _budget(event)
    by_id = {f.id: f for f in _fs(event)}
    client, props, notes = boto3.client("bedrock-runtime"), {}, list(event.get("notes", []))
    for r in event["ranked"]:
        p, n = propose(by_id[r["finding_id"]], Classification(event["classes"][r["finding_id"]]), False, client, MODEL(), b, guardrail=GUARD())
        props[r["finding_id"]] = [x.__dict__ for x in p]
        notes += n
    return {**event, "proposals": props, "notes": notes, "budget": b.to_dict()}


def request_approval_handler(event, context):
    """Invoked with a task token; publishes the request and returns. The workflow waits for the callback."""
    ranked = [RankedFinding(**r) for r in event["ranked"]]
    props = {k: [Proposal(**p) for p in v] for k, v in event["proposals"].items()}
    msg = build_approval_message(ranked, props) + f"\n\nRun: {event['run_id']}\nToken: {event['task_token']}"
    boto3.client("sns").publish(TopicArn=os.environ["TOPIC_ARN"], Subject="Attesta approval request", Message=msg)
    return {}


def approval_callback_handler(event, context):
    """Send the owner's decision (or rejection) to resume the workflow."""
    sfn = boto3.client("stepfunctions")
    if event.get("rejected"):
        sfn.send_task_failure(taskToken=event["task_token"], error="Rejected", cause="rejected by approver")
    else:
        sfn.send_task_success(taskToken=event["task_token"], output=json.dumps(event.get("decisions", {})))
    return {"ok": True}


def deliver_handler(event, context):
    """Version 1 puts manual and script modes into the report only; nothing is executed or applied."""
    from attesta.approval import parse_decisions
    ranked = [RankedFinding(**r) for r in event["ranked"]]
    props = {k: [Proposal(**p) for p in v] for k, v in event["proposals"].items()}
    decisions = parse_decisions(event.get("approval", {}), ranked, props, event.get("approval", {}).get("default_mode"))
    deliveries = {}
    repo = os.environ.get("GITHUB_REPO")
    if repo and decisions:
        from attesta.delivery.github_client import GitHubRestClient, resolve_token
        from attesta.delivery.github_pr import open_pull_request
        gh, by_id = GitHubRestClient(resolve_token()), {f.id: f for f in _fs(event)}
        for fid, mode in decisions.items():
            prop = next(p for p in props[fid] if p.mode == mode)
            url = open_pull_request(gh, repo, by_id[fid], prop)
            if url:
                deliveries[fid] = url
    return {**event, "decisions": decisions, "deliveries": deliveries}


def evidence_handler(event, context):
    b = _budget(event)
    by_id = {f.id: f for f in _fs(event)}
    items = [(by_id[f], None) for f in event.get("decisions", {}) if f in by_id]
    ev = draft_evidence(items, event.get("framework", "soc2"), boto3.client("bedrock-runtime"), MODEL(), b, GUARD())
    run = RunRecord(event["run_id"], event.get("status", "completed"), event.get("framework", "soc2"), MODEL(), _fs(event),
                    event["classes"], {}, [RankedFinding(**r) for r in event["ranked"]],
                    {k: [Proposal(**p) for p in v] for k, v in event["proposals"].items()}, event.get("decisions", {}),
                    event.get("deliveries", {}), ev, event.get("notes", []), b.to_dict())
    s3, bucket = boto3.client("s3"), os.environ["REPORT_BUCKET"]
    s3.put_object(Bucket=bucket, Key=f"runs/{run.run_id}/report.md", Body=render_report(run).encode(), ContentType="text/markdown")
    s3.put_object(Bucket=bucket, Key=f"runs/{run.run_id}/report.html", Body=render_html(run).encode(), ContentType="text/html")
    return {**event, "report_key": f"runs/{run.run_id}/report.html"}


def report_failure_handler(event, context):
    """Writes a report for rejected, timed-out, budget-exceeded or failed runs. Nothing is delivered."""
    status = event.get("status", "failed")
    run = RunRecord(event.get("run_id", "unknown"), status, event.get("framework", "soc2"), MODEL(),
                    notes=[str(event.get("error", {}))], budget=event.get("budget", {}))
    bucket = os.environ["REPORT_BUCKET"]
    boto3.client("s3").put_object(Bucket=bucket, Key=f"runs/{run.run_id}/report.md", Body=render_report(run).encode())
    return {"status": status}
