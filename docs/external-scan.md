# Outside view

An optional feature that looks at your account the way an outsider would, and keeps watch for newly published vulnerabilities. It is off by default and only works if a scanner image has been deployed (see [infra/scanner/README.md](../infra/scanner/README.md)).

## What is scanned

Assets found from the AWS account itself: internet-facing load balancers, public IP addresses, API Gateway endpoints and domains, CloudFront distributions, S3 buckets with website hosting, publicly accessible databases, and public DNS records that point at them. A DNS record that points somewhere the account does not own is listed but marked out of scope. Each asset gets a fingerprint (what is listening, what software and version it reports). Nothing outside the account is added by hand.

## Ownership guard

Before any request leaves the scanner, the target must pass `probeable()` in `src/attesta/exposure/scope.py`:

- Addresses that are not globally routable (private, loopback, link-local, reserved) are refused.
- Host strings are validated character by character.
- A name that resolves outside what the account owns is refused unless you confirm it on the Assets page. Confirmation can be withdrawn.

## What is never done

- No exploitation, no fuzzing, no brute-forcing, no credential guessing, no denial of service.
- No templates with attack payloads or out-of-band callbacks. Templates are filtered by `safe_template()`, and template ids are built by code, never by a model.
- No request rate above the configured cap (default 5 per second, maximum 20).
- No request bodies and no method other than GET, HEAD or OPTIONS in any template. Redirects are not followed and local-network addresses are refused by the scanner itself.
- No changes to the asset. The scanner and feeds roles are read-only toward AWS, cannot call the function that applies fixes, and can write only the outside-view record types.

Review the provider's current policy on security testing before running it against your account: <https://aws.amazon.com/security/penetration-testing/>. The policy has changed over time and differs by service, so this page does not restate it.

## Feeds

| Feed | Used for |
|---|---|
| CISA Known Exploited Vulnerabilities | Which CVEs are exploited now |
| NVD (API 2.0) | CVE details and affected products and versions |
| FIRST EPSS | Likelihood of exploitation |
| nuclei-templates (bundled in the image) | Which CVEs have a check-only template |

The feeds Lambda syncs them hourly (or at the chosen interval), keeps serious or exploited CVEs, and asks the Advisor agent whether any could apply to a stored fingerprint. No possible match means no traffic to your assets.

## Outcomes

| Outcome | Meaning |
|---|---|
| Confirmed | A check-only template matched and the validator agreed |
| Possible | A version suggests exposure but no check could confirm it |
| No match | The check ran and found nothing |
| Unknown | A tool failed or timed out, the host answered on no port, or a listing call was denied. Unknown never closes an existing finding. |

Findings appear in Issues with source "external" and show their evidence. They use the same flow as other issues: fix, accept risk (with a reason and an expiry, after which the issue reopens), or re-check. The one automatic fix is closing an exposed security-group port, limited to the exact range found.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `external_scan` | off | Master switch |
| `feed_every` | 1h | How often feeds are checked |
| `kev_email` | on | Email when an exploited CVE matches an asset |
| `external_rate` | 5 | Requests per second, 1 to 20 |
| `max_assets_per_run` | 25 | Assets checked in one scan, 1 to 100 |
| `feed_token_budget` | 20000 | Model tokens per feed run |
| `confirmed_assets` | none | Hosts you confirmed as yours |

The daily scan runs at 03:00 UTC (a fixed schedule rule in Terraform).

## Turning it off

Switch it off in Settings, or leave `scanner_image_uri` empty so the scanner is not deployed. Existing outside-view findings stay until you resolve them.

## Limits

- Version matching depends on what a service reveals about itself; hidden or altered banners lead to "possible" or no result.
- A template-less CVE can only ever be "possible".
- The feeds depend on third-party services being reachable. A failed sync is shown and retried.
- A DNS name in one of your hosted zones counts as yours when its records lead to your resources. If a zone is stale (the domain was delegated elsewhere), the name could still resolve to someone else; remove stale zones.
- Re-check of an outside-view finding waits for the scanner, and can time out on a slow host. Try again, or wait for the next daily run.
- Assets not seen by the last daily discovery (more than 36 hours) are not probed by match-triggered checks.
- Assets behind private networks are not seen from outside and are out of scope.
