"""Synthetic run used by `attesta demo`; needs no AWS account."""
from attesta.agents.evidence import EvidenceEntry
from attesta.models import Finding, Proposal, RankedFinding
from attesta.report import RunRecord


def sample_run() -> RunRecord:
    fs = [
        Finding("f-1", "S3 bucket allows public read", "CRITICAL", "arn:aws:s3:::acme-demo-assets", "AwsS3Bucket", ("CC6.1",), "Public ACL"),
        Finding("f-2", "Security group open to 0.0.0.0/0 on port 22", "HIGH", "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc", "AwsEc2SecurityGroup", ("CC6.6",)),
        Finding("f-3", "RDS instance not encrypted at rest", "HIGH", "arn:aws:rds:us-east-1:123456789012:db:acme-demo-db", "AwsRdsDbInstance", ("CC6.7",)),
        Finding("f-4", "CloudTrail log validation disabled", "MEDIUM", None, "AwsAccount", ("CC7.2",)),
        Finding("f-5", "IAM password policy is weak", "LOW", None, "AwsAccount", ("CC6.1",)),
    ]
    cls = {"f-1": "managed_code", "f-2": "managed_drifted", "f-3": "managed_code", "f-4": "unmanaged", "f-5": "unmanaged"}
    ranked = [RankedFinding(f.id, i + 1, r) for i, (f, r) in enumerate(zip(fs, [
        "Publicly readable data store.", "Admin port exposed to the internet.", "Unencrypted database holds customer data.",
        "Weakens audit trail integrity.", "Low blast radius."]))]
    props = {"f-1": [Proposal("f-1", "terraform", "- acl = public-read\n+ acl = private", plan_summary="Plan: 0 to add, 1 to change, 0 to destroy.", variant="fix"),
                     Proposal("f-1", "manual", "1. Open the bucket.\n2. Block public access.\n\nVerify: re-run the check.")],
             "f-4": [Proposal("f-4", "script", 'set -euo pipefail\nrun() { if [ -n "${DRY_RUN:-}" ]; then echo "$@"; else "$@"; fi; }\nrun aws cloudtrail update-trail --name acme-demo-trail --enable-log-file-validation', rollback="aws cloudtrail update-trail --name acme-demo-trail --no-enable-log-file-validation")]}
    ev = [EvidenceEntry("CC6.1", "Public access to a data store was identified and a change was proposed.", ("f-1",), "https://example.com/pr/1")]
    return RunRecord("demo-0001", "completed", "soc2", "example-model", fs, cls, {"f-2": "low"}, ranked, props,
                     {"f-1": "terraform", "f-4": "script"}, {"f-1": "https://example.com/pr/1"}, ev,
                     ["Demo data only."], dict(max_tokens=50000, max_steps=20, tokens=18250, steps=6))
