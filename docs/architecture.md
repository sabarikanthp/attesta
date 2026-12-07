# Architecture

```
Browser (static site on CloudFront + S3)
   | sign-in: Cognito hosted login, authorization code + PKCE
   v
API Gateway (HTTP API, JWT authorizer)
   v
api Lambda  -- reads/writes -->  DynamoDB (settings, findings, scan history)
   |  \--> Bedrock (explanations, fix guides, evidence drafts)
   |  \--> actions Lambda (the only writer)
EventBridge (hourly) --> scan Lambda --> Security Hub (read) --> DynamoDB, SNS email
```

| Part | Purpose |
|---|---|
| Web app (`web/`) | Wizard, dashboard, issues, reports, settings. Plain JavaScript, no build step, inline SVG charts. `?demo` serves sample data. |
| api Lambda | Routes for settings, setup checks, findings, guides, resolve, re-check and evidence. Read-only toward AWS resources. |
| scan Lambda | Runs hourly. Skips unless the saved schedule says it is due. Pulls findings, filters them by the selected frameworks, tracks new / resolved / reappeared issues, ranks new ones, optionally auto-fixes safe ones, records history, emails on new serious issues. |
| actions Lambda | The only code that changes anything: vetted fixes, enabling Security Hub standards and Config, opening pull requests, storing the GitHub token. |
| DynamoDB | Settings, one item per finding (status, explanation, guide, history), and scan history. |

## Resolution options

1. **Automatic**: fixed, reviewed code keyed by Security Hub control id (`remediators.py`). Not model-written. Requires confirmation in the UI unless the user chose "fix safe things automatically".
2. **Manual steps** and 3. **Script**: model-written, then validated. Scripts allow only `run aws ...` lines with literal arguments plus a fixed dry-run guard, and are never executed by Attesta.
4. **Pull request**: commits the proposed steps or script to the configured repository for review.

**Re-check** uses a direct state check for the automatic-fix controls, and otherwise asks AWS Config to re-evaluate and re-reads the finding from Security Hub (which can take up to a day to update).

## Frameworks

SOC 2 and HIPAA are checked with the AWS Foundational Security Best Practices standard; NIST 800-53, CIS and PCI DSS use their own Security Hub standards. The wizard enables the standards that the chosen frameworks need.

## Safety and limits

- A person approves every change. Model output is validated, never trusted.
- Untrusted text is delimited as data in every prompt; a Bedrock guardrail screens prompt attacks.
- The api and scan roles cannot change resources; the actions role has narrow write permissions (see `infra/terraform/iam.tf`).
- Per-scan token and step budgets cap model use.
- Evidence is a draft for review, not a certification. Unmanaged-resource detection depends on what AWS Config records.
- The HTTP API limits a request to 30 seconds, so a slow model response can fail; retrying works.
