from attesta.models import Classification


def available_modes(c: Classification, repo_provided: bool) -> tuple[str, ...]:
    return ("manual", "script", "terraform") if repo_provided else ("manual", "script")
