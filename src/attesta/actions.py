"""The only code with write access: vetted fixes, setup helpers, GitHub pull requests."""
from __future__ import annotations

import os

from attesta import remediators
from attesta.models import Finding


def _clients():
    from attesta.service import Clients
    return Clients()


def enable_standards(c, standards: set[str]) -> dict:
    sh = c("securityhub")
    try:
        sh.describe_hub()
    except Exception:
        sh.enable_security_hub(EnableDefaultStandards=False)
    avail = sh.describe_standards().get("Standards", [])
    arns = []
    for frag in standards:
        m = sorted(s["StandardsArn"] for s in avail if f"/{frag}/" in s["StandardsArn"])
        if m:
            arns.append(m[-1])
    if arns:
        sh.batch_enable_standards(StandardsSubscriptionRequests=[{"StandardsArn": a} for a in arns])
    return {"enabled": arns}


def enable_config(c) -> dict:
    acct = c("sts").get_caller_identity()["Account"]
    region = c("s3").meta.region_name
    bucket = f"attesta-config-{acct}-{region}"
    try:
        c("iam").create_service_linked_role(AWSServiceName="config.amazonaws.com")
    except Exception:
        pass
    s3 = c("s3")
    try:
        s3.create_bucket(Bucket=bucket, **({} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}))
    except Exception as e:
        if "BucketAlreadyOwnedByYou" not in str(e):
            raise
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True))
    import json
    pol = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{acct}/Config/*",
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(pol))
    cs = c("config")
    cs.put_configuration_recorder(ConfigurationRecorder={"name": "attesta", "roleARN": f"arn:aws:iam::{acct}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig",
                                                         "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": False}})
    cs.put_delivery_channel(DeliveryChannel={"name": "attesta", "s3BucketName": bucket})
    cs.start_configuration_recorder(ConfigurationRecorderName="attesta")
    return {"bucket": bucket}


def open_pr(c, repo: str, f: Finding, mode: str, body: str, rollback: str | None) -> dict:
    from attesta.delivery.github_client import GitHubRestClient, resolve_token
    from attesta.delivery.github_pr import _slug
    gh = GitHubRestClient(resolve_token())
    branch = f"attesta/{_slug(f.id)}"
    ext = "sh" if mode == "script" else "md"
    text = f"# {f.title}\n\nSeverity: {f.severity}\nResource: {f.resource_arn}\n\n" + ("```sh\n" + body + "\n```\n" if mode == "script" else body + "\n")
    if rollback:
        text += "\n## Rollback\n\n```sh\n" + rollback + "\n```\n"
    gh.create_branch(repo, branch)
    gh.commit_files(repo, branch, {f"attesta/fixes/{_slug(f.id)}.{ext}.md" if ext == "sh" else f"attesta/fixes/{_slug(f.id)}.md": text}, f"docs: proposed fix for {f.title[:60]}")
    url = gh.open_pr(repo, branch, f"fix: {f.title[:70]}", f"Proposed remediation for `{f.security_control}` ({f.severity}). Review before applying; nothing has been changed.")
    return {"url": url}


def _finding(d: dict) -> Finding:
    return Finding(**{**d, "control_ids": tuple(d.get("control_ids", ())), "standards": tuple(d.get("standards", ())),
                      "target_ports": tuple(d.get("target_ports", ()))})


def handler(event, context=None):
    c = _clients()
    act = event["action"]
    if act == "apply_fix":
        return remediators.apply(_finding(event["finding"]), c)
    if act == "enable_standards":
        return enable_standards(c, set(event["standards"]))
    if act == "enable_config":
        return enable_config(c)
    if act == "reevaluate":
        c("config").start_config_rules_evaluation(ConfigRuleNames=[event["rule"]])
        return {"ok": True}
    if act == "save_github_token":
        sm, arn = c("secretsmanager"), os.environ["GITHUB_SECRET_ARN"]
        sm.put_secret_value(SecretId=arn, SecretString=event["token"])
        return {"ok": True}
    if act == "open_pr":
        return open_pr(c, event["repo"], _finding(event["finding"]), event["mode"], event["body"], event.get("rollback"))
    raise ValueError(f"unknown action {act}")
