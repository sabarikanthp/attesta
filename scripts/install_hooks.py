"""Install a pre-commit hook that runs the identifier scan on staged files."""
from pathlib import Path

HOOK = "#!/bin/sh\nexec python scripts/scan_identifiers.py --staged\n"

if __name__ == "__main__":
    hook = Path(".git/hooks/pre-commit")
    hook.write_text(HOOK, encoding="utf-8", newline="\n")
    hook.chmod(0o755)
    print(f"installed {hook}")
