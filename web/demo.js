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
  const E = (key, sev, title, host, assetId, desc, why, conf, extra) => Object.assign({
    key, id: "ext/" + assetId + "/" + key, severity: sev, security_control: "", title, resource_arn: null, host, asset_id: assetId, description: desc, why,
    frameworks: [], status: "open", source: "external", confidence: conf, auto_fix_available: false, auto_fix_preview: null, priority: 1,
    history: hist(3600 * 8), control_ids: [], evidence: {}, cve: null,
  }, extra || {});
  findings.push(
    E("e1", "HIGH", "Port 22 is open to the whole internet on bastion.acme-demo.example.com", "bastion.acme-demo.example.com", "as4", "Security group sg-0abc1234 allows port 22 from any address.",
      "Anyone on the internet can reach this login service, which makes it a common way in.", "confirmed",
      {resource_arn: "arn:aws:ec2:::security-group/sg-0abc1234", security_control: "ATTESTA.EXT.OPEN_PORT", auto_fix_available: true,
       auto_fix_preview: "Close this port to the whole internet. Connections from the internet to it will stop.", evidence: {security_group: "sg-0abc1234", from_port: 22, to_port: 22}}),
    E("e2", "CRITICAL", "CVE-2099-0001 may affect www.acme-demo.example.com", "www.acme-demo.example.com", "as1", "Demo web server flaw that is being exploited in the wild.",
      "nginx 1.24.0 is in the affected range. No safe check exists yet, so this could not be confirmed.", "possible",
      {cve: "CVE-2099-0001", evidence: {product: "nginx", version: "1.24.0", kev: true, reason: "nginx 1.24.0 is in the affected range"}}),
    E("e3", "MEDIUM", "Admin panel is reachable from the internet", "cdn.acme-demo.example.com", "as3", "A check-only template matched at https://cdn.acme-demo.example.com/admin.",
      "Admin pages are a frequent target. Restrict access or remove the page.", "confirmed",
      {evidence: {template_id: "demo-admin-panel", matched_at: "https://cdn.acme-demo.example.com/admin", response: "<title>Admin sign in</title>", validator: "The page title shows an admin sign-in form."}}),
    E("e4", "LOW", "Website certificate expires soon", "api.acme-demo.example.com", "as2", "The certificate on this API name expires within a month.",
      "An expired certificate breaks the API for every client.", "confirmed", {status: "accepted", accepted: {reason: "Renewal is scheduled with the provider", until: now() + 20 * 86400}}));
  const assets = [
    {id: "as1", kind: "alb", host: "www.acme-demo.example.com", in_scope: true, reason: "", last_scanned: now() - 3600 * 5, fingerprint: {software: [{product: "nginx", version: "1.24.0"}], ports: [80, 443], tls: {protocol: "tls13", expires: now() + 90 * 86400}}},
    {id: "as2", kind: "apigw", host: "api.acme-demo.example.com", in_scope: true, reason: "", last_scanned: now() - 3600 * 5, fingerprint: {software: [{product: "envoy", version: null}], ports: [443], tls: {protocol: "tls12", expires: now() + 20 * 86400}}},
    {id: "as3", kind: "cloudfront", host: "cdn.acme-demo.example.com", in_scope: true, reason: "", last_scanned: now() - 3600 * 5, fingerprint: {software: [{product: "cloudfront", version: null}], ports: [443], tls: {protocol: "tls13", expires: now() + 200 * 86400}}},
    {id: "as4", kind: "eip", host: "bastion.acme-demo.example.com", in_scope: true, reason: "", last_scanned: now() - 3600 * 5, fingerprint: {software: [], ports: [], tls: {protocol: null, expires: null}}},
    {id: "as5", kind: "s3site", host: "acme-demo-site.s3-website-us-east-1.amazonaws.com", in_scope: true, reason: "", last_scanned: now() - 3600 * 5, fingerprint: {software: [{product: "amazons3", version: null}], ports: [80], tls: {protocol: null, expires: null}}},
    {id: "as6", kind: "route53", host: "docs.acme-demo.example.com", in_scope: false, reason: "points outside this account", last_scanned: 0, fingerprint: null},
    {id: "as7", kind: "route53", host: "status.acme-demo.example.com", in_scope: false, reason: "points outside this account", last_scanned: 0, fingerprint: null},
  ];
  const cves = [
    {id: "CVE-2099-0001", summary: "Demo web server flaw that is being exploited in the wild.", kev: true, epss: 0.91, cvss: 9.8, published: now() - 3600 * 20, has_check: false},
    {id: "CVE-2099-0002", summary: "Demo remote access appliance flaw, exploited in the wild.", kev: true, epss: 0.74, cvss: 9.1, published: now() - 3600 * 30, has_check: true},
    {id: "CVE-2099-0003", summary: "Demo database driver flaw with public exploit code.", kev: false, epss: 0.32, cvss: 8.1, published: now() - 3600 * 50, has_check: true},
    {id: "CVE-2099-0004", summary: "Demo content management plugin flaw.", kev: false, epss: 0.12, cvss: 7.4, published: now() - 3600 * 70, has_check: false},
  ];
  const feeds = {kev: {last_success: now() - 1800, last_error: "", count: 1180}, nvd: {last_success: now() - 1800, last_error: "", count: 214}, epss: {last_success: now() - 1800, last_error: "", count: 214}};
  const xhist = [3, 3, 4, 4, 5, 4, 3, 3].map((open, i, a) => ({t: now() - (a.length - i) * 3600 * 24, open, confirmed: open - 1, possible: 1}));
  const state = {
    settings: {frameworks: ["soc2", "hipaa"], scan_every: "1h", auto_fix: "ask", notify_email: "", github_repo: "", model_id: "demo", max_tokens_per_scan: 60000, setup_complete: true,
      external_scan: true, feed_every: "1h", kev_email: true, external_rate: 5, max_assets_per_run: 25, feed_token_budget: 20000, confirmed_assets: []},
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
  const extFindings = () => findings.filter((f) => f.source === "external");
  function extSummary() {
    const all = extFindings(), live = all.filter((f) => f.status !== "resolved" && f.status !== "accepted");
    return {open: live.length, confirmed: live.filter((f) => f.confidence === "confirmed").length, possible: live.filter((f) => f.confidence === "possible").length,
      kev_open: live.filter((f) => f.evidence && f.evidence.kev).length, accepted: all.filter((f) => f.status === "accepted").length};
  }
  const assetRows = () => assets.map((a) => Object.assign({}, a, {findings: extFindings().filter((f) => f.asset_id === a.id && f.status !== "resolved" && f.status !== "accepted").length, confirmed: state.settings.confirmed_assets.includes(a.host)}));
  function summary() {
    const comp = findings.filter((f) => f.source !== "external"), open = comp.filter((f) => f.status !== "resolved"), by = {}, fw = {};
    SEV.forEach((s) => by[s] = open.filter((f) => f.severity === s).length);
    open.forEach((f) => f.frameworks.forEach((k) => { if (state.settings.frameworks.includes(k)) fw[k] = (fw[k] || 0) + 1; }));
    return {open: open.length, resolved: comp.length - open.length, awaiting_check: open.filter((f) => f.status === "awaiting_check").length, by_severity: by, by_framework: fw, history: scans.concat([{t: now() - 60, open: open.length}]), external: extSummary()};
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
    if (p === "/api/exposure") {
      const rows = assetRows();
      const kinds = {}; rows.forEach((a) => kinds[a.kind] = (kinds[a.kind] || 0) + 1);
      return {enabled: state.settings.external_scan, summary: extSummary(), assets: {total: rows.length, in_scope: rows.filter((a) => a.in_scope).length, unverified: rows.filter((a) => !a.in_scope).length, by_kind: kinds},
        feeds: Object.fromEntries(Object.entries(feeds).map(([k, f]) => [k, Object.assign({}, f, {stale: false})])), last_feed_run: now() - 1800, last_scan: Math.max(...assets.map((a) => a.last_scanned)),
        history: xhist.concat([{t: now() - 60, open: extSummary().open, confirmed: extSummary().confirmed, possible: extSummary().possible}])};
    }
    if (p === "/api/assets") return {assets: assetRows()};
    if (p === "/api/threats") return {cves: cves.map((c) => {
      const hits = extFindings().filter((f) => f.cve === c.id && f.status !== "resolved");
      return Object.assign({}, c, {outcome: hits.some((f) => f.confidence === "confirmed") ? "confirmed" : hits.length ? "possible" : "no_match", hosts: hits.map((f) => f.host)});
    })};
    if (p === "/api/exposure/scan") { if (!state.settings.external_scan) throw new Error("turn on the external scan in Settings first"); xhist.push({t: now(), open: extSummary().open, confirmed: extSummary().confirmed, possible: extSummary().possible}); assets.forEach((a) => { if (a.in_scope) a.last_scanned = now(); }); return {started: true}; }
    const am = p.match(/^\/api\/assets\/(\w+)\/(confirm|unconfirm)$/);
    if (am) {
      const a = assets.find((x) => x.id === am[1]);
      if (!a) throw new Error("unknown asset");
      if (a.in_scope) throw new Error("this asset already belongs to your account");
      const list = state.settings.confirmed_assets.filter((h) => h !== a.host);
      state.settings.confirmed_assets = am[2] === "confirm" ? list.concat([a.host]) : list;
      return state.settings;
    }
    if (p === "/api/evidence") return {controls: {"CC6.1": "Logical access security", "CC6.6": "Boundary protection", "CC7.1": "Vulnerability detection"}, entries: [
      {control_id: "CC6.1", narrative: "Public access to a customer data bucket was detected and a fix was prepared for approval.", finding_ids: ["demo/a1"], delivery_ref: null},
      {control_id: "CC6.6", narrative: "An internet-open administrative port was detected and a one-click fix is available.", finding_ids: ["demo/a2"], delivery_ref: null},
      {control_id: "CC7.1", narrative: "Scans run on a schedule and new findings are ranked and tracked to resolution.", finding_ids: ["demo/a4", "demo/a7"], delivery_ref: null}]};
    const m = p.match(/^\/api\/findings\/(\w+)(?:\/(guide|resolve|recheck))?$/);
    if (m) {
      const f = findings.find((x) => x.key === m[1]);
      if (m[2] === "guide") f.guide = guide;
      if (m[2] === "resolve" && body.mode === "accept") {
        if (!String(body.reason || "").trim()) throw new Error("a reason is required to accept a risk");
        f.status = "accepted"; f.accepted = {reason: body.reason.trim(), until: now() + Number(body.days || 30) * 86400}; f.history.push({t: now(), event: "risk accepted", detail: body.reason.trim()});
      } else if (m[2] === "resolve") { f.status = "awaiting_check"; f.history.push({t: now(), event: body.mode === "auto" ? "auto fix" : "marked done " + body.mode, detail: body.mode === "auto" ? "Applied the fix" : "waiting for re-check"}); }
      if (m[2] === "recheck") { f.status = "resolved"; f.history.push({t: now(), event: "verified", detail: "check passed"}); }
      return pub(f);
    }
    return {};
  };
})();
