import re

GUARD = 'run() { if [ -n "${DRY_RUN:-}" ]; then echo "$@"; else "$@"; fi; }'
BAD = [";", "&&", "||", "`", "$(", "|", ">", "<"]
QUOTED_OR_SAFE = re.compile(r"^aws [a-z0-9-]+ [a-z0-9-]+( --?[a-z0-9-]+( ([\"'][^\"']*[\"']|[A-Za-z0-9_./:=,@+-]+|\"?\$[A-Za-z_]+\"?))?)*$")


def validate_script(script: str) -> list[str]:
    problems = []
    lines = [l.strip() for l in script.splitlines() if l.strip()]
    if "DRY_RUN" not in script:
        problems.append("missing DRY_RUN guard")
    for l in lines:
        if l.startswith("#") or l == "set -euo pipefail" or l == GUARD:
            continue
        core = l[len("run "):] if l.startswith("run ") else l
        if any(b in l for b in BAD) or "$(" in l:
            problems.append(f"forbidden shell syntax: {l}")
        elif not core.startswith("aws "):
            problems.append(f"only aws commands allowed: {l}")
        elif not QUOTED_OR_SAFE.match(core):
            problems.append(f"unquoted or unsafe argument: {l}")
    return problems
