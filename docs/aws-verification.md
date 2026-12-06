# Verifying in a real AWS account

Use a sandbox account. Costs are a few cents for a small run.

## Prerequisites

1. Security Hub enabled with the AWS Foundational Security Best Practices standard (it needs AWS Config recording; Security Hub can enable it).
2. Bedrock model access granted for the model you pass with `--model`.
3. Credentials in your shell (`aws login` or an SSO profile) with read access to Security Hub and invoke access to Bedrock.
4. At least a few findings. Create cheap ones on purpose: an S3 bucket with public access block disabled, a security group open on port 22, an account without a password policy. Delete them afterwards.

## Local run (no deployment)

1. `attesta check --region <region>` and confirm three PASS lines.
2. `attesta run --region <region> --framework soc2` and choose a mode at the prompt.
3. Open `attesta-out/report.html`. Expect: ranked findings, per-finding fixes, an evidence table, and token usage under the budget.
4. Re-run and answer `n` at the prompt. Expect status `rejected` and a report that states nothing was delivered.

## Deployed workflow

1. `terraform apply -var model_id=<id> -var notify_email=<your address>` in `infra/terraform`, then confirm the SNS subscription email.
2. Start it: `aws stepfunctions start-execution --state-machine-arn <output> --input "{}"`.
3. The approval email contains a task token. Reply with `attesta approve --run-id <id> --token <token> --decisions decisions.json`, where the file holds `{"default_mode": "manual"}` or `{"rejected": true}`.
4. Check the reports bucket for `runs/<id>/report.html`.
5. `terraform destroy` when finished.

Record results privately; do not commit real account ids or output.
