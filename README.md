# Attesta

Attesta reads AWS Security Hub findings, ranks them by real risk, proposes reviewable fixes, and drafts audit evidence. Nothing is changed until a person approves.

It does not replace Security Hub, Config or Audit Manager. It uses them as the data source and adds the layer on top.

## What you get

- **A dashboard report** (`report.html`): severity and classification charts, a budget gauge, filterable finding cards, expandable fixes, an evidence table and sticky navigation. One self-contained file, light and dark aware.
- **Three fix modes per finding**: a Terraform change (validated with `terraform plan` first), a manual checklist, or an AWS CLI script with a dry-run guard and a rollback. Attesta never runs scripts or applies changes.
- **Resources outside Terraform**: findings are classified as managed, drifted, or unmanaged. With no repo, everything is unmanaged and only manual and script modes apply.
- **Safety limits**: an approval gate, a per-run token and step budget, read-only AWS access for the analysis steps, Bedrock Guardrails, and untrusted finding text kept inside delimited data blocks.
- **Evidence drafts** mapped to SOC 2 or HIPAA control ids, citing the finding behind each entry.

## Quick start

```
pip install -e .
attesta demo            # renders attesta-out/report.html from sample data, no AWS needed
```

## Try it on a real AWS account

Use a sandbox account with Security Hub enabled and Bedrock model access granted.

```
attesta check --region us-east-1            # PASS/FAIL for identity, Security Hub, Bedrock
attesta run --region us-east-1 --framework soc2
```

`attesta run` collects findings, ranks them, prepares fixes, asks you in the terminal which mode to use, then writes `attesta-out/report.html` and `report.md`. Add `--github-repo owner/name` to open Terraform fixes as pull requests (token from `GITHUB_TOKEN` or `gh auth token`). Add `--repo PATH` to include a Terraform repo (a `terraform.tfstate` and optional `plan.json` refresh-only plan in that folder).

See [docs/aws-verification.md](docs/aws-verification.md) for a step-by-step account test and the deployed workflow.

## Deploy the workflow

`infra/terraform` creates the Step Functions workflow, Lambda functions, an encrypted reports bucket, an SNS approval topic and a guardrail. Names derive from `name_prefix`.

```
cd infra/terraform
terraform init
terraform apply -var model_id=<bedrock model or inference profile id>
```

## Development

```
pip install -e . pytest
python -m pytest
python scripts/install_hooks.py   # pre-commit scan for identifiers and secrets
```

Architecture notes: [docs/architecture.md](docs/architecture.md).
