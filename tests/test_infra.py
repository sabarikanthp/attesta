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


def test_api_and_scan_roles_use_reader_policy_only():
    assert IAM.count("data.aws_iam_policy_document.reader.json") == 2


def test_write_actions_live_only_in_actions_policy():
    assert "s3:PutBucketPublicAccessBlock" in block("actions")
    assert "s3:PutBucketPublicAccessBlock" not in block("reader")


def test_api_route_requires_jwt():
    main = (TF / "main.tf").read_text()
    assert 'authorization_type = "JWT"' in main and "allow_admin_create_user_only = true" in main


def test_preflight_route_is_not_authorized():
    main = (TF / "main.tf").read_text()
    assert 'route_key          = "OPTIONS /api/{proxy+}"' in main
