# Attesta

Attesta watches an AWS account for compliance problems, explains each one in plain language, and helps you fix it. It is built for people who are not engineers: everything is set up and operated from a web app, with a short setup wizard.

It does not replace Security Hub, Config or Audit Manager. It uses them as the data source and adds the layer on top: ranking, explanations, fixes you can approve, and audit evidence.

## What you get

- **A setup wizard and settings screens.** Pick the frameworks you care about (SOC 2, HIPAA, NIST 800-53, CIS, PCI DSS), choose how often to scan, and decide how fixes are handled. No command line needed.
- **Scheduled scans.** Hourly by default, or every 6 hours, daily, or only on demand. New serious issues can be emailed to you.
- **A dashboard.** Severity and framework charts, a trend line, and a "fix these first" list.
- **For every issue:** what was found, why it matters, and how to fix it your way:
  - **Fix it for me**: a small set of well-understood fixes (blocking public buckets, closing SSH/RDP to the world, turning on versioning, a stronger password policy) applied with one click after you confirm. Optionally applied automatically as soon as they are found.
  - **Step-by-step instructions** for the console.
  - **A script** with a dry-run switch and an undo, which you run yourself.
  - **A pull request** to your repository with the proposed fix.
- **Re-check.** After you fix something, press Re-check to confirm it worked.
- **Evidence drafts** for audits, citing the issues behind each statement.
- **An outside view (optional, off by default).** Attesta finds the internet-facing assets in your account (load balancers, public addresses, API endpoints, distributions, public buckets), checks them for exposed services and known vulnerabilities, and watches public vulnerability feeds every hour. When a new serious vulnerability could apply to something you run, it checks only that asset. Findings go through the same fix, accept-risk and re-check flow. Checks are read-only and limited to assets found in your own account: see [docs/external-scan.md](docs/external-scan.md).
- **Safety limits:** a human approves every change, fixes come from a reviewed list rather than from model-written commands, scripts pass a strict validator and are never run for you, token budgets cap model use, and writes are isolated in one narrowly scoped function.

## Screenshots

The images below use built-in sample data.

![Overview with severity chart, trend and the issues to fix first](docs/screenshots/overview.png)

| | |
|---|---|
| ![Issues list with one-click fix tags](docs/screenshots/issues.png) | ![Issue details: what was found, why it matters, how to fix it](docs/screenshots/issue-detail.png) |
| ![Setup wizard: choose frameworks](docs/screenshots/wizard-frameworks.png) | ![Setup wizard: account checks](docs/screenshots/wizard-checks.png) |
| ![Settings](docs/screenshots/settings.png) | ![Dark mode](docs/screenshots/overview-dark.png) |
| ![Exposure dashboard](docs/screenshots/exposure.png) | ![Assets list](docs/screenshots/assets.png) |
| ![Threat feed](docs/screenshots/threats.png) | ![An outside-view issue with its evidence](docs/screenshots/external-issue.png) |

## Try the interface without AWS

Open the live demo from the **Website** link in the repository sidebar (sample data, no sign-in, nothing is saved).

Or serve the `web` folder and open it with `?demo` for sample data:

```
cd web
python -m http.server 8000
# open http://localhost:8000/?demo
```

## Deploy to your AWS account

Requires Terraform, an AWS account, and Bedrock model access.

```
cd infra/terraform
terraform init
terraform apply -var model_id=<bedrock model or inference profile id> -var admin_email=you@example.com
```

The outside view needs a scanner container image. Without it everything else works and that feature stays off. To enable it, build the image in `infra/scanner`, push it to the repository Terraform creates, then apply again with `-var scanner_image_uri=<image uri>`. See [infra/scanner/README.md](infra/scanner/README.md).

Terraform prints the site address and emails the admin a sign-in invitation. Open the site, sign in, and follow the wizard. It checks Security Hub, AWS Config and model access, and can turn the first two on for you.

## Command line (optional, for developers)

```
pip install -e .
attesta demo      # sample report, no AWS needed
attesta check     # verify AWS access
attesta run       # one-off local run with a terminal prompt
```

More: [docs/architecture.md](docs/architecture.md), [docs/external-scan.md](docs/external-scan.md), [docs/aws-verification.md](docs/aws-verification.md).

## Development

```
pip install -e . pytest
python -m pytest
python scripts/install_hooks.py   # pre-commit scan for identifiers and secrets
```
