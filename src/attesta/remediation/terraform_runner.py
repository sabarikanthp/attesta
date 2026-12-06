from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass
class PlanResult:
    ok: bool
    summary: str


class TerraformRunner(Protocol):
    def validate_and_plan(self, workdir: Path, diff: str) -> PlanResult: ...


class SubprocessTerraformRunner:
    """Applies the diff to a temp copy, then runs validate and plan. Never apply."""

    def validate_and_plan(self, workdir: Path, diff: str) -> PlanResult:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "repo"
            shutil.copytree(workdir, copy, ignore=shutil.ignore_patterns(".git", ".terraform"))
            r = subprocess.run(["git", "apply", "--unsafe-paths", "-"], input=diff, text=True, cwd=copy, capture_output=True)
            if r.returncode:
                return PlanResult(False, "diff did not apply: " + r.stderr[:300])
            for cmd in (["terraform", "init", "-backend=false", "-input=false"], ["terraform", "validate"],
                        ["terraform", "plan", "-input=false", "-lock=false", "-no-color"]):
                r = subprocess.run(cmd, cwd=copy, capture_output=True, text=True)
                if r.returncode:
                    return PlanResult(False, f"{cmd[1]} failed: {r.stderr[:300]}")
            return PlanResult(True, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "plan ok")
