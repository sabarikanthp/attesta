"""Scan text files for identifiers that must not reach a public repository."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

PLACEHOLDER_ACCOUNT = "123456789012"
MOTIVE = re.compile(r"\b(interviews?|recruiters?|portfolio|job[ -]search|hiring manager)\b", re.I)
ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
EMAIL = re.compile(r"[\w.+-]+@([\w-]+\.)+[a-z]{2,}", re.I)
SEP = "[" + chr(92) + chr(92) + "/]"
WIN_PATH = re.compile("[A-Za-z]:" + SEP + "(Users|temp)" + SEP, re.I)
AWS_KEY = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
SAFE_EMAIL_DOMAINS = ("example.com", "users.noreply.github.com")
SELF = {"scripts/scan_identifiers.py", "tests/test_scan_identifiers.py", "scripts/install_hooks.py"}


@dataclass(frozen=True)
class Violation:
    path: Path
    line: int
    rule: str


def load_denylist() -> list[str]:
    name = os.environ.get("ATTESTA_DENYLIST")
    if not name or not Path(name).is_file():
        return []
    return [t.strip().lower() for t in Path(name).read_text(encoding="utf-8").splitlines() if t.strip()]


def _scan_line(line: str, denylist: list[str]) -> list[str]:
    rules = []
    if any(m != PLACEHOLDER_ACCOUNT for m in ACCOUNT.findall(line)):
        rules.append("account-id")
    if MOTIVE.search(line):
        rules.append("motive-word")
    if any(not m.group(0).lower().endswith(SAFE_EMAIL_DOMAINS) for m in EMAIL.finditer(line)):
        rules.append("email")
    if WIN_PATH.search(line):
        rules.append("local-path")
    if AWS_KEY.search(line):
        rules.append("aws-key")
    low = line.lower()
    if any(t in low for t in denylist):
        rules.append("denylist")
    return rules


def scan_paths(paths: list[Path], denylist: list[str]) -> list[Violation]:
    out: list[Violation] = []
    for p in paths:
        if p.as_posix().endswith(tuple(SELF)):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            out.extend(Violation(p, i, r) for r in _scan_line(line, denylist))
    return out


def scan_text(text: str, denylist: list[str] | None = None) -> list[str]:
    return [r for line in text.splitlines() for r in _scan_line(line, denylist or [])]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--staged"]:
        names = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
                               capture_output=True, text=True, check=True).stdout.split()
        paths = [Path(n) for n in names]
    else:
        paths = [p for a in args for p in (Path(a).rglob("*") if Path(a).is_dir() else [Path(a)])
                 if p.is_file() and ".git" not in p.parts]
    bad = scan_paths(paths, load_denylist())
    for v in bad:
        print(f"{v.path}:{v.line}: {v.rule}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
