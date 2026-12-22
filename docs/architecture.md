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

Outside view (optional):
EventBridge (hourly) --> feeds Lambda --> CISA KEV, NVD, EPSS --> DynamoDB
                              | Advisor agent: could a new CVE apply to a stored asset fingerprint?
                              +-- match + template --> scanner Lambda (container: httpx + nuclei)
EventBridge (daily)  --> scanner Lambda --> discover assets (read-only AWS calls)
                              | Planner agent picks checks, code builds the template ids
                              | Validator agent reads the evidence
                              +--> findings (source: external) --> same resolve / re-check flow
```

| Part | Purpose |
|---|---|
| Web app (`web/`) | Wizard, dashboard, issues, reports, settings. Plain JavaScript, no build step, inline SVG charts. `?demo` serves sample data. |
| api Lambda | Routes for settings, setup checks, findings, guides, resolve, re-check and evidence. Read-only toward AWS resources. |
| scan Lambda | Runs hourly. Skips unless the saved schedule says it is due. Pulls findings, filters them by the selected frameworks, tracks new / resolved / reappeared issues, ranks new ones, optionally auto-fixes safe ones, records history, emails on new serious issues. |
| actions Lambda | The only code that changes anything: vetted fixes, enabling Security Hub standards and Config, opening pull requests, storing the GitHub token. |
| feeds Lambda | Runs hourly when the outside view is on. Syncs the public feeds, prefilters to serious or exploited CVEs, asks the Advisor which stored asset fingerprints they could apply to, and queues the scanner for matches. No match means no traffic to any asset. |
| scanner Lambda | Container image (httpx and nuclei, pinned and checksum-verified), optional. Daily and on-demand: discovers assets, fingerprints them, runs check-only templates, and re-checks external findings. Read-only role. |
| ECR repository | Holds the scanner image (immutable tags, scan on push). |
| DynamoDB | Settings, one item per finding (status, explanation, guide, history), scan history, and for the outside view: assets, CVEs, feed state, the template index, match results and scan snapshots. |

## Agents

Four model agents, each a single JSON call whose output is validated by code. None can run a tool, and none builds a command.

| Agent | Role | Bounded by |
|---|---|---|
| Advisor | Decide which new CVEs could apply to which asset fingerprints | Only fingerprints already stored; answers are cached per CVE and fingerprint |
| Planner | Choose which checks to run on an asset | Code turns the choice into template ids from a filtered allow-list |
| Validator | Read the evidence and say confirmed, possible, no match or unknown | Evidence is passed as data; its verdict cannot create a template or a target |
| Explainer | Explain a finding and propose fixes (the existing fix agent) | Same limits as for compliance findings |

Recon, scheduling, scope checks and persistence are plain code.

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
- Outside-view checks are check-only: templates containing fuzzing, attack payloads, out-of-band callbacks or similar are filtered out, template ids are built by code, requests are rate-capped, and targets are limited to assets found in the account (see [external-scan.md](external-scan.md)).
- A scanner tool failure is recorded as unknown, never as "nothing found", so a broken run cannot close a real finding.
- The feeds and scanner roles are read-only toward AWS and have their own narrow policies: no access to the actions Lambda, and DynamoDB writes limited by key prefix. The only writer is still the actions Lambda.
- Per-scan token and step budgets cap model use.
- Evidence is a draft for review, not a certification. Unmanaged-resource detection depends on what AWS Config records.
- The HTTP API limits a request to 30 seconds, so a slow model response can fail; retrying works.
