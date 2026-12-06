# Contributing to Attesta

Bug reports, fixes, docs improvements and ideas are welcome.

## Before you open an issue or pull request

- **Never include real data**: no account numbers, access keys, tokens, real findings, real emails or machine paths. Use made-up examples (`user@example.com`, account `123456789012`).
- Report security problems privately, as described in [SECURITY.md](SECURITY.md).
- Every pull request runs the tests and an identifier scan on GitHub, and needs the maintainer's review before it can be merged (see `.github/CODEOWNERS`).

## Set up for development

```
pip install -e . pytest
python -m pytest -q                 # no AWS account needed
python scripts/install_hooks.py     # pre-commit identifier scan
```

Tests use fakes, so they never touch a real account. To check a change against AWS, follow [docs/aws-verification.md](docs/aws-verification.md) in a sandbox account and tear it down afterwards.

## Pull requests

- Keep each pull request to one change and describe what it does and why in plain terms.
- Add or update a test for behaviour you change.
- Model output is never trusted: new code that acts on it must validate it first.
