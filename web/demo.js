"use strict";
/* Demo mode: sample data held in the page. Enabled when config.json contains {"demo": true}. No network, no AWS. */
(function () {
  const now = () => Math.floor(Date.now() / 1000);
  const hist = (d) => [{t: now() - d, event: "detected", detail: ""}];
  const F = (key, sev, control, title, arn, desc, why, fw, auto, extra) => Object.assign({
    key, id: "demo/" + key, severity: sev, security_control: control, title, resource_arn: arn, description: desc, why, frameworks: fw,
    status: "open", auto_fix_available: !!auto, auto_fix_preview: auto || null, priority: 1, history: hist(3600 * 5), control_ids: [],
  }, extra || {});
  const findings = [
    F("a1", "CRITICAL", "S3.8", "S3 bucket allows public access", "arn:aws:s3:::acme-demo-customer-exports", "Block public access is turned off for this bucket, so anyone on the internet could read its files.", "This bucket looks like it holds customer exports. Public exposure of customer data is the fastest way to a reportable incident.", ["soc2", "hipaa"], "Block all public access on this bucket. Existing public links stop working."),
    F("a2", "HIGH", "EC2.53", "Security group allows SSH from anywhere", "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc1234", "Port 22 is open to 0.0.0.0/0, so any computer on the internet can try to log in.", "Remote-admin ports open to the world are scanned constantly and are a common way in.", ["soc2", "nist"], "Remove firewall rules that allow SSH/RDP from anywhere on the internet. Connections from the internet will stop."),
    F("a3", "HIGH", "RDS.3", "Database storage is not encrypted", "arn:aws:rds:us-east-1:123456789012:db:acme-demo-db", "Data on this database's disks is not encrypted at rest.", "If a disk snapshot is ever shared or lost, the data inside is readable. Auditors ask for this specifically.", ["soc2", "hipaa", "nist"], null),
    F("a4", "MEDIUM", "S3.14", "S3 bucket versioning is off", "arn:aws:s3:::acme-demo-assets", "Versioning is not enabled, so a deleted or overwritten file cannot be recovered.", "Accidental deletes become permanent. Low risk of attack, but a real recovery gap.", ["soc2"], "Turn on versioning so deleted or overwritten files can be recovered."),
    F("a5", "MEDIUM", "IAM.7", "Account password policy is weak", null, "The account password policy does not require long, complex passwords.", "Weak passwords make account takeover easier, and every framework asks for a password standard.", ["soc2", "nist"], "Require stronger account passwords. Existing users must follow it at next change."),
    F("a6", "LOW", "S3.9", "S3 access logging is not enabled", "arn:aws:s3:::acme-demo-logs-src", "Server access logging is off, so there is no record of who read this bucket.", "Logs are how you reconstruct what happened after an incident.", ["soc2"], null),
    F("a7", "MEDIUM", "CloudTrail.4", "CloudTrail log validation is disabled", null, "Log file validation is off, so tampering with audit logs could go unnoticed.", "Audit evidence is only trusted if it cannot be quietly edited.", ["soc2", "nist"], null, {status: "resolved", history: [{t: now() - 86400, event: "detected", detail: ""}, {t: now() - 3600, event: "verified", detail: "check passed"}]}),
  ];
  const state = {
    settings: {frameworks: ["soc2", "hipaa"], scan_every: "1h", auto_fix: "ask", notify_email: "", github_repo: "", model_id: "demo", max_tokens_per_scan: 60000, setup_complete: true},
    frameworks: {
      soc2: {name: "SOC 2", blurb: "Security controls auditors ask for most often. Checked with the AWS best-practices standard."},
      hipaa: {name: "HIPAA", blurb: "Safeguards for health data. Checked with the AWS best-practices standard."},
      nist: {name: "NIST 800-53", blurb: "US government security control catalog."},
      cis: {name: "CIS AWS Foundations", blurb: "Widely used hardening checklist for AWS accounts."},
      pci: {name: "PCI DSS", blurb: "Rules for handling payment card data."},
    },
    intervals: ["off", "1h", "6h", "24h"],
  };
  const SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
  const scans = [11, 10, 10, 9, 8, 9, 7, 6, 6].map((open, i, a) => ({t: now() - (a.length - i) * 3600, open}));
  function summary() {
    const open = findings.filter((f) => f.status !== "resolved"), by = {}, fw = {};
    SEV.forEach((s) => by[s] = open.filter((f) => f.severity === s).length);
    open.forEach((f) => f.frameworks.forEach((k) => { if (state.settings.frameworks.includes(k)) fw[k] = (fw[k] || 0) + 1; }));
    return {open: open.length, resolved: findings.length - open.length, awaiting_check: open.filter((f) => f.status === "awaiting_check").length, by_severity: by, by_framework: fw, history: scans.concat([{t: now() - 60, open: open.length}])};
  }
  const guide = {
    options: [
      {mode: "manual", body: "1. Open the AWS console and go to the resource.\n2. Open the Permissions or Settings tab.\n3. Apply the recommended setting.\n4. Save and confirm the warning.\n5. Come back here and press Re-check.\n\nVerify: the setting shows as enabled in the console."},
      {mode: "script", body: "set -euo pipefail\nrun() { if [ -n \"${DRY_RUN:-}\" ]; then echo \"$@\"; else \"$@\"; fi; }\nrun aws s3api put-public-access-block --bucket \"acme-demo-customer-exports\" --public-access-block-configuration \"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\"", rollback: "aws s3api delete-public-access-block --bucket \"acme-demo-customer-exports\""},
    ],
  };
  const pub = (f) => JSON.parse(JSON.stringify(f));
  window.demoApi = async function (path, method, body) {
    await new Promise((r) => setTimeout(r, 120));
    const url = new URL(path, "http://x"), p = url.pathname;
    if (p === "/api/state") return {...state, summary: summary()};
    if (p === "/api/settings") { Object.assign(state.settings, body); return state.settings; }
    if (p === "/api/setup/check") return {checks: [
      {key: "securityhub", title: "Security Hub", ok: true, detail: "Turned on."},
      {key: "standards", title: "Compliance checks for your frameworks", ok: true, detail: "All selected checks are enabled."},
      {key: "config", title: "AWS Config recording", ok: true, detail: "Recording."},
      {key: "model", title: "AI model access", ok: true, detail: "Working."}]};
    if (p === "/api/setup/complete") { state.settings.setup_complete = true; return state.settings; }
    if (p === "/api/scan") { scans.push({t: now(), open: summary().open}); return {started: true}; }
    if (p === "/api/findings") return {findings: findings.map(pub).sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity))};
    if (p === "/api/evidence") return {controls: {"CC6.1": "Logical access security", "CC6.6": "Boundary protection", "CC7.1": "Vulnerability detection"}, entries: [
      {control_id: "CC6.1", narrative: "Public access to a customer data bucket was detected and a fix was prepared for approval.", finding_ids: ["demo/a1"], delivery_ref: null},
      {control_id: "CC6.6", narrative: "An internet-open administrative port was detected and a one-click fix is available.", finding_ids: ["demo/a2"], delivery_ref: null},
      {control_id: "CC7.1", narrative: "Scans run on a schedule and new findings are ranked and tracked to resolution.", finding_ids: ["demo/a4", "demo/a7"], delivery_ref: null}]};
    const m = p.match(/^\/api\/findings\/(\w+)(?:\/(guide|resolve|recheck))?$/);
    if (m) {
      const f = findings.find((x) => x.key === m[1]);
      if (m[2] === "guide") f.guide = guide;
      if (m[2] === "resolve") { f.status = "awaiting_check"; f.history.push({t: now(), event: body.mode === "auto" ? "auto fix" : "marked done " + body.mode, detail: body.mode === "auto" ? "Applied the fix" : "waiting for re-check"}); }
      if (m[2] === "recheck") { f.status = "resolved"; f.history.push({t: now(), event: "verified", detail: "check passed"}); }
      return pub(f);
    }
    return {};
  };
})();
