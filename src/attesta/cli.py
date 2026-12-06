from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from attesta.approval import DecisionError, parse_decisions
from attesta.report import SEV_COLOR, render_html, render_report

MODES = ("terraform", "manual", "script")
DEFAULT_MODEL = "us.anthropic.claude-sonnet-4-6"


def _c(text, hex_, bold=False):
    if not sys.stdout.isatty():
        return str(text)
    r, g, b = (int(hex_[i:i + 2], 16) for i in (1, 3, 5))
    return f"\x1b[{'1;' if bold else ''}38;2;{r};{g};{b}m{text}\x1b[0m"


def _bars(run):
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        n = sum(1 for f in run.findings if f.severity == s)
        if n:
            print(f"  {_c(s.ljust(13), SEV_COLOR[s], True)} {_c('â–ˆ' * min(n, 40), SEV_COLOR[s])} {n}")


def summarize(run, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(render_report(run), encoding="utf-8")
    (out / "report.html").write_text(render_html(run), encoding="utf-8")
    print(_c(f"\nRun {run.run_id}: {run.status}", "#16a34a" if run.status == "completed" else "#d97706", True))
    _bars(run)
    print(f"  tokens {run.budget.get('tokens', 0)}/{run.budget.get('max_tokens', 0)}")
    print(f"\nOpen the dashboard: {(out / 'report.html').resolve()}")


def _prompt(ranked, proposals):
    by = {r.finding_id: r for r in ranked}
    print()
    for r in ranked:
        modes = [p.mode for p in proposals.get(r.finding_id, [])]
        print(f" {_c('#' + str(r.rank), '#2563eb', True)} {r.finding_id}\n    {r.reason}\n    modes: {', '.join(modes) or 'none'}")
    ans = input("\nApprove? [a]ll with default mode / [n]one / or mode name (manual|script|terraform): ").strip().lower()
    if ans in ("n", "none", ""):
        return {"rejected": True}
    return {"default_mode": "manual" if ans in ("a", "all") else ans}


def cmd_demo(a):
    from attesta.demo import sample_run
    summarize(sample_run(), Path(a.out))
    return 0


def cmd_check(a):
    import boto3
    s = boto3.Session(region_name=a.region)
    ok = True
    for name, fn in [
        ("identity", lambda: s.client("sts").get_caller_identity()["Account"]),
        ("securityhub", lambda: s.client("securityhub").describe_hub()["HubArn"]),
        ("bedrock model", lambda: s.client("bedrock-runtime").converse(modelId=a.model, messages=[{"role": "user", "content": [{"text": "ok"}]}], inferenceConfig={"maxTokens": 5})["stopReason"]),
    ]:
        try:
            fn()
            print(_c("PASS", "#16a34a", True), name)
        except Exception as e:
            ok = False
            print(_c("FAIL", "#dc2626", True), name, type(e).__name__, str(e)[:120])
    return 0 if ok else 1


def cmd_run(a):
    import boto3
    from attesta.pipeline import run_local
    from attesta.remediation.terraform_runner import SubprocessTerraformRunner
    repo = Path(a.repo) if a.repo else None
    s = boto3.Session(region_name=a.region)
    github = None
    if a.github_repo:
        from attesta.delivery.github_client import GitHubRestClient, resolve_token
        github = GitHubRestClient(resolve_token())
    approve = (lambda r, p: {"default_mode": a.default_mode}) if a.yes else _prompt
    run = run_local(s, repo=repo, framework=a.framework, default_mode=a.default_mode, model_id=a.model,
                    approve=approve, github=github, github_repo=a.github_repo, runner=SubprocessTerraformRunner() if repo else None,
                    say=lambda m: print(_c("â€º", "#2563eb", True), m))
    summarize(run, Path(a.out))
    return 0 if run.status in ("completed", "rejected") else 1


def cmd_approve(a):
    payload = json.loads(Path(a.decisions).read_text("utf-8"))
    import boto3
    sfn = boto3.client("stepfunctions", region_name=a.region)
    try:
        out = payload if payload.get("rejected") else {"decisions": payload.get("decisions", {}), "default_mode": payload.get("default_mode")}
        if not payload.get("rejected") and not out["decisions"] and not out["default_mode"]:
            raise DecisionError("no decisions given")
    except DecisionError as e:
        print(e, file=sys.stderr)
        return 2
    if payload.get("rejected"):
        sfn.send_task_failure(taskToken=a.token, error="Rejected", cause="rejected")
    else:
        sfn.send_task_success(taskToken=a.token, output=json.dumps(out))
    print("sent")
    return 0


def main(argv: list[str] | None = None) -> int:
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="attesta", description="Rank findings, propose fixes, draft audit evidence.")
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--region", default=None)
    common.add_argument("--model", default=DEFAULT_MODEL)
    d = sub.add_parser("demo", help="render a sample dashboard, no AWS needed")
    d.add_argument("--out", default="attesta-out")
    d.set_defaults(fn=cmd_demo)
    c = sub.add_parser("check", parents=[common], help="verify AWS access, Security Hub and Bedrock")
    c.set_defaults(fn=cmd_check)
    r = sub.add_parser("run", parents=[common], help="run the pipeline locally against an AWS account")
    r.add_argument("--repo")
    r.add_argument("--framework", choices=["soc2", "hipaa"], default="soc2")
    r.add_argument("--default-mode", choices=MODES, dest="default_mode")
    r.add_argument("--github-repo", help="owner/name; Terraform fixes are opened as pull requests here")
    r.add_argument("--yes", action="store_true", help="approve all with the default mode (needs --default-mode)")
    r.add_argument("--out", default="attesta-out")
    r.set_defaults(fn=cmd_run)
    ap = sub.add_parser("approve", parents=[common], help="answer a deployed workflow's approval request")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--decisions", required=True)
    ap.set_defaults(fn=cmd_approve)
    a = p.parse_args(argv)
    if getattr(a, "yes", False) and not a.default_mode:
        print("--yes requires --default-mode", file=sys.stderr)
        return 2
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
