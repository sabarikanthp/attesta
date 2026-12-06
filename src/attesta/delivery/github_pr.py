from __future__ import annotations

from typing import Protocol

from attesta.models import Finding, Proposal


class GitHubClient(Protocol):
    def create_branch(self, repo: str, branch: str) -> None: ...
    def commit_files(self, repo: str, branch: str, files: dict[str, str], message: str) -> None: ...
    def open_pr(self, repo: str, branch: str, title: str, body: str) -> str: ...


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in s.lower())[:40].strip("-")


def open_pull_request(client: GitHubClient, repo: str, finding: Finding, proposal: Proposal) -> str | None:
    if proposal.mode != "terraform":
        return None
    branch = f"attesta/{_slug(finding.id)}"
    title = f"fix: {finding.title[:70]}"
    body = (f"Addresses finding `{finding.id}` ({finding.severity}).\n\n"
            f"Variant: {proposal.variant or 'fix'}\n\nPlan summary: {proposal.plan_summary}\n\n"
            "Generated change; review before merging. Nothing has been applied.")
    client.create_branch(repo, branch)
    client.commit_files(repo, branch, {f"attesta/{_slug(finding.id)}.patch": proposal.body}, title)
    return client.open_pr(repo, branch, title, body)
