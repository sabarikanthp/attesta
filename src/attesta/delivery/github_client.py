"""Minimal GitHub REST client (urllib only). The only write path out of Attesta besides S3 reports."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import urllib.request

API = "https://api.github.com"


def resolve_token() -> str:
    """GITHUB_TOKEN, else a Secrets Manager secret (GITHUB_SECRET_ARN), else `gh auth token`."""
    if os.environ.get("GITHUB_TOKEN"):
        return os.environ["GITHUB_TOKEN"]
    if os.environ.get("GITHUB_SECRET_ARN"):
        import boto3
        return boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["GITHUB_SECRET_ARN"])["SecretString"].strip()
    return subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()


class GitHubRestClient:
    def __init__(self, token: str, opener=urllib.request.urlopen):
        self._token, self._open = token, opener

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
                                              "Content-Type": "application/json", "User-Agent": "attesta"})
        with self._open(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")

    def create_branch(self, repo: str, branch: str) -> None:
        default = self._call("GET", f"/repos/{repo}")["default_branch"]
        sha = self._call("GET", f"/repos/{repo}/git/ref/heads/{default}")["object"]["sha"]
        self._call("POST", f"/repos/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha})

    def commit_files(self, repo: str, branch: str, files: dict[str, str], message: str) -> None:
        for path, content in files.items():
            self._call("PUT", f"/repos/{repo}/contents/{path}",
                       {"message": message, "branch": branch, "content": base64.b64encode(content.encode()).decode()})

    def open_pr(self, repo: str, branch: str, title: str, body: str) -> str:
        default = self._call("GET", f"/repos/{repo}")["default_branch"]
        return self._call("POST", f"/repos/{repo}/pulls", {"title": title, "head": branch, "base": default, "body": body})["html_url"]
