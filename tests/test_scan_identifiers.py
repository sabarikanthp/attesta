from pathlib import Path

from scan_identifiers import scan_paths


def scan(tmp_path, text, denylist=()):
    f = tmp_path / "a.txt"
    f.write_text(text, encoding="utf-8")
    return {v.rule for v in scan_paths([f], list(denylist))}


def test_flags_real_account_id(tmp_path):
    assert "account-id" in scan(tmp_path, "acct 999988887777")


def test_allows_placeholder_account_id(tmp_path):
    assert scan(tmp_path, "acct 123456789012") == set()


def test_flags_motive_words(tmp_path):
    assert "motive-word" in scan(tmp_path, "Built for a Job Search")


def test_flags_email_outside_example_com(tmp_path):
    assert "email" in scan(tmp_path, "me@corp.io")
    assert scan(tmp_path, "me@example.com") == set()


def test_flags_windows_user_path(tmp_path):
    assert "local-path" in scan(tmp_path, "C:" + chr(92) + "Users" + chr(92) + "someone")


def test_flags_aws_access_key_pattern(tmp_path):
    assert "aws-key" in scan(tmp_path, "AKIAABCDEFGHIJKLMNOP")


def test_flags_private_denylist_term(tmp_path):
    assert "denylist" in scan(tmp_path, "Hello SecretCo", ["secretco"])
