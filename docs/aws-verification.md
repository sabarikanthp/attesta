# Verifying in a real AWS account

Use a sandbox account. Costs are small (Lambda, DynamoDB on demand, CloudFront, plus Security Hub and Config while enabled).

1. Deploy: `terraform apply -var model_id=<id> -var admin_email=<your address>` in `infra/terraform`.
2. Open the printed `site_url`, sign in with the emailed temporary password, and complete the wizard. It reports whether Security Hub, the compliance standards, AWS Config and model access are ready, and can enable the first three.
3. To create something to find, apply `infra/testbed` (deliberately misconfigured, tagged, temporary resources). Findings take roughly 10 to 30 minutes to appear.
4. Press **Scan now**. Open an issue to see why it matters and the fix options. If a one-click fix exists, apply it, then press **Re-check**.
5. Open **Reports**, choose a framework, and create an evidence draft.
6. Clean up: `terraform destroy` in `infra/testbed` and in `infra/terraform`, and disable Security Hub and stop the Config recorder if you turned them on only for testing.

Record results privately; do not commit real account ids or output.
