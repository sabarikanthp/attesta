import re
from pathlib import Path

TF = Path(__file__).parent.parent / "infra" / "terraform"
IAM = (TF / "iam.tf").read_text()


def block(name):
    m = re.search(r'data "aws_iam_policy_document" "%s" \{(.*?)\n\}\n' % name, IAM, re.S)
    return m.group(1)


def test_reader_policy_has_no_resource_changing_actions():
    text = block("reader")
    for bad in (":Put", ":Create", ":Delete", ":Update", ":Revoke", ":Enable", ":Start"):
        hits = [l for l in text.splitlines() if bad in l and "dynamodb:PutItem" not in l and "logs:" not in l]
        assert not hits, hits


def test_read_only_roles_use_reader_policy_only():
    assert IAM.count("data.aws_iam_policy_document.reader.json") == 2  # api and scan; feeds and scanner have their own, narrower policies


def test_write_actions_live_only_in_actions_policy():
    assert "s3:PutBucketPublicAccessBlock" in block("actions")
    assert "s3:PutBucketPublicAccessBlock" not in block("reader")


def test_api_route_requires_jwt():
    main = (TF / "main.tf").read_text()
    assert 'authorization_type = "JWT"' in main and "allow_admin_create_user_only = true" in main


def test_preflight_route_is_not_authorized():
    main = (TF / "main.tf").read_text()
    assert 'route_key          = "OPTIONS /api/{proxy+}"' in main


MAIN = (TF / "main.tf").read_text()
VARS = (TF / "variables.tf").read_text()


def test_feeds_and_scanner_cannot_reach_the_actions_function_or_settings_writers():
    for name in ("feeds", "scanner"):
        text = block(name)
        assert 'fn_arn["actions"]' not in text and "sns:Subscribe" not in text and "securityhub:" not in text, name
        assert "data.aws_iam_policy_document.%s.json" % name in IAM
    assert 'fn_arn["scanner"]' in block("feeds") and "route53:" not in block("feeds")  # feeds queues the scanner, never discovers


def test_discovery_reads_are_scanner_only_and_apigateway_is_narrowed():
    assert "route53:ListHostedZones" not in block("reader") and "apigateway:GET" not in block("reader")
    text = block("scanner")
    assert re.search(r'"apigateway:GET"\s*\]\s*\n\s*resources\s*=\s*\[[^\]]*/apis[^\]]*/domainnames', text, re.S)


def test_reader_policy_gains_only_read_actions_for_discovery():
    text = block("scanner")
    for needed in ("route53:ListHostedZones", "route53:ListResourceRecordSets", "cloudfront:ListDistributions",
                   "elasticloadbalancing:DescribeLoadBalancers", "ec2:DescribeAddresses", "ec2:DescribeNetworkInterfaces",
                   "apigateway:GET", "rds:DescribeDBInstances", "s3:GetBucketWebsite", "s3:ListAllMyBuckets"):
        assert needed in text, needed
    assert "route53:Change" not in text and "*:*" not in text


def test_only_the_actions_policy_can_revoke_security_group_rules():
    assert "ec2:RevokeSecurityGroupIngress" in block("actions") and "RevokeSecurityGroupIngress" not in block("reader")


def test_scanner_is_optional():
    assert 'variable "scanner_image_uri"' in VARS and 'default     = ""' in VARS.split('"scanner_image_uri"')[1]
    assert "scanner_on = var.scanner_image_uri" in MAIN
    for resource in ('resource "aws_lambda_function" "scanner"', 'resource "aws_iam_role" "scanner"', 'resource "aws_cloudwatch_event_rule" "daily_scan"'):
        body = MAIN.split(resource)[1] if resource in MAIN else IAM.split(resource)[1]
        assert "count" in body.split("\n}\n")[0] and "local.scanner_on" in body.split("\n}\n")[0], resource
    assert re.search(r'SCANNER_FN\s*=\s*local\.scanner_on \? local\.fn_arn\["scanner"\] : ""', MAIN)


def test_scanner_is_a_container_image_with_the_long_timeout():
    body = MAIN.split('resource "aws_lambda_function" "scanner"')[1].split("\n}\n")[0]
    assert 'package_type  = "Image"' in body and "timeout       = 900" in body and "image_uri" in body


def test_daily_scan_rule_and_hourly_feeds_target_present():
    assert 'schedule_expression = "cron(0 3 * * ? *)"' in MAIN and r'{\"mode\":\"daily\"}' in MAIN
    assert 'resource "aws_cloudwatch_event_target" "feeds"' in MAIN and "attesta.jobs.feeds_handler" in MAIN


def test_ecr_repository_scans_on_push_and_is_immutable():
    body = MAIN.split('resource "aws_ecr_repository" "scanner"')[1].split("\n}\n")[0]
    assert "scan_on_push = true" in body and 'image_tag_mutability = "IMMUTABLE"' in body


def test_every_declared_lambda_handler_exists():
    import importlib
    for path in re.findall(r'handler\s*=\s*"(attesta\.[\w.]+)"', MAIN):
        mod, fn = path.rsplit(".", 1)
        assert callable(getattr(importlib.import_module(mod), fn)), path


def test_scanner_image_definition_pins_versions_and_verifies_checksums():
    d = (TF.parent / "scanner" / "Dockerfile").read_text()
    assert "ARG NUCLEI_VERSION=" in d and "ARG HTTPX_VERSION=" in d and "sha256sum -c" in d
    assert 'CMD ["attesta.jobs.scanner_handler"]' in d and "ENV HOME=/tmp" in d
