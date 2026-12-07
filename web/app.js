"use strict";
const SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
const SEVC = {CRITICAL: "#dc2626", HIGH: "#ea580c", MEDIUM: "#ca8a04", LOW: "#2563eb", INFORMATIONAL: "#6b7280"};
const NICE = {CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFORMATIONAL: "Info"};
const STATUS = {open: "Needs attention", awaiting_check: "Waiting for re-check", resolved: "Fixed"};
let CFG, S = {}, FINDINGS = [], scanning = false;

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat(3)) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(k));
  return e;
}
const $ = (s) => document.querySelector(s);
function toast(msg) { const t = h("div", {class: "toast", role: "status"}, msg); document.body.append(t); setTimeout(() => t.remove(), 3500); }
function ago(t) { if (!t) return "never"; const m = Math.round((Date.now() / 1000 - t) / 60); return m < 1 ? "just now" : m < 60 ? m + " min ago" : m < 1440 ? Math.round(m / 60) + " h ago" : Math.round(m / 1440) + " d ago"; }
const spinner = (el, text) => el.replaceChildren(h("span", {class: "spin"}), text ? " " + text : "");

/* ---------- auth: Cognito hosted login, authorization code + PKCE ---------- */
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function login() {
  const verifier = b64(crypto.getRandomValues(new Uint8Array(32)));
  sessionStorage.setItem("pkce", verifier);
  const challenge = b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  location.href = `https://${CFG.cognitoDomain}/oauth2/authorize?response_type=code&client_id=${CFG.clientId}&scope=openid+email&redirect_uri=${encodeURIComponent(location.origin + "/")}&code_challenge=${challenge}&code_challenge_method=S256`;
}
async function tokenCall(params) {
  const r = await fetch(`https://${CFG.cognitoDomain}/oauth2/token`, {method: "POST", headers: {"content-type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams({client_id: CFG.clientId, redirect_uri: location.origin + "/", ...params})});
  if (!r.ok) throw new Error("login failed");
  const t = await r.json(), old = JSON.parse(sessionStorage.getItem("tok") || "{}");
  sessionStorage.setItem("tok", JSON.stringify({id: t.id_token, refresh: t.refresh_token || old.refresh, exp: Date.now() + (t.expires_in - 60) * 1000}));
}
async function token() {
  if (CFG.demo) return "demo";
  let t = JSON.parse(sessionStorage.getItem("tok") || "null");
  if (t && t.exp < Date.now() && t.refresh) {
    try { await tokenCall({grant_type: "refresh_token", refresh_token: t.refresh}); t = JSON.parse(sessionStorage.getItem("tok")); } catch { t = null; }
  }
  if (!t || t.exp < Date.now()) { await login(); return new Promise(() => {}); }
  return t.id;
}
async function api(path, method = "GET", body) {
  if (CFG.demo) return window.demoApi(path, method, body);
  const r = await fetch(CFG.apiUrl + path, {method, headers: {authorization: "Bearer " + await token(), "content-type": "application/json"}, body: body ? JSON.stringify(body) : undefined});
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { sessionStorage.removeItem("tok"); await login(); }
  if (!r.ok) throw new Error(j.error || "Something went wrong");
  return j;
}

/* ---------- charts (inline SVG) ---------- */
const NS = "http://www.w3.org/2000/svg";
function svgEl(n, a) { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); return e; }
function donut(data, colors, label) {
  const total = Object.values(data).reduce((a, b) => a + b, 0), svg = svgEl("svg", {viewBox: "0 0 140 140", width: 150, role: "img", "aria-label": label});
  if (!total) svg.append(svgEl("circle", {cx: 70, cy: 70, r: 52, fill: "none", stroke: "var(--line)", "stroke-width": 18}));
  let a0 = -Math.PI / 2;
  for (const [k, v] of Object.entries(data)) {
    if (!v) continue;
    const a1 = a0 + 2 * Math.PI * v / total, f = (a) => [70 + 52 * Math.cos(a), 70 + 52 * Math.sin(a)];
    if (v === total) svg.append(svgEl("circle", {cx: 70, cy: 70, r: 52, fill: "none", stroke: colors[k], "stroke-width": 18}));
    else {
      const [x0, y0] = f(a0), [x1, y1] = f(a1 - 0.02);
      svg.append(svgEl("path", {d: `M${x0} ${y0} A52 52 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1} ${y1}`, fill: "none", stroke: colors[k], "stroke-width": 18, "stroke-linecap": "round"}));
    }
    a0 = a1;
  }
  const t = svgEl("text", {x: 70, y: 78, "text-anchor": "middle", "font-size": 26, "font-weight": 700, fill: "currentColor"}); t.textContent = total; svg.append(t);
  return svg;
}
function spark(points) {
  const w = 360, hgt = 90, svg = svgEl("svg", {viewBox: `0 0 ${w} ${hgt}`, width: "100%", role: "img", "aria-label": "Open issues over time"});
  if (points.length < 2) { const t = svgEl("text", {x: 8, y: 50, fill: "var(--mut)"}); t.textContent = "The trend appears after a few scans."; svg.append(t); return svg; }
  const max = Math.max(...points, 1), xs = (i) => 8 + i * (w - 16) / (points.length - 1), ys = (v) => hgt - 10 - v * (hgt - 24) / max;
  const d = points.map((v, i) => `${i ? "L" : "M"}${xs(i)} ${ys(v)}`).join(" ");
  svg.append(svgEl("path", {d: d + ` L${xs(points.length - 1)} ${hgt - 10} L8 ${hgt - 10} Z`, fill: "var(--brand)", opacity: ".12"}),
    svgEl("path", {d, fill: "none", stroke: "var(--brand)", "stroke-width": 2.5, "stroke-linejoin": "round"}));
  return svg;
}

/* ---------- shell ---------- */
async function refresh() { S = await api("/api/state"); }
function go(p) { location.hash = p; }
function shell(active, content) {
  const urgent = (S.summary.by_severity.CRITICAL || 0) + (S.summary.by_severity.HIGH || 0);
  const nav = [["overview", "Overview", "◐"], ["findings", "Issues", "⚑"], ["reports", "Reports", "▤"], ["settings", "Settings", "⚙"]];
  return h("div", {class: "shell"},
    h("aside", {class: "side"}, h("div", {class: "logo"}, h("i", {}, "✓"), "Attesta"),
      h("nav", {class: "nav"}, nav.map(([k, t, ic]) => h("a", {href: "#/" + k, class: active === k ? "on" : ""}, h("span", {"aria-hidden": "true"}, ic), t, k === "findings" && urgent ? h("span", {class: "count"}, urgent) : null))),
      h("div", {class: "foot"}, h("button", {class: "btn sm", onclick: () => { if (CFG.demo) return location.reload(); sessionStorage.clear(); location.href = `https://${CFG.cognitoDomain}/logout?client_id=${CFG.clientId}&logout_uri=${encodeURIComponent(location.origin + "/")}`; }}, "Sign out"))),
    h("main", {}, content));
}
function render(node) { $("#app").replaceChildren(node); window.scrollTo(0, 0); }
async function pollScan(before) {
  scanning = true;
  for (let i = 0; i < 45; i++) {
    await new Promise((r) => setTimeout(r, 4000)); await refresh();
    if (S.summary.history.length && S.summary.history[S.summary.history.length - 1].t > before) break;
  }
  scanning = false; route(); toast("Scan finished");
}
async function scanNow() {
  const before = (S.summary.history.slice(-1)[0] || {t: 0}).t;
  try { await api("/api/scan", "POST"); toast("Scan started. This takes a minute or two."); pollScan(before); route(); } catch (e) { toast(e.message); }
}

/* ---------- overview ---------- */
function overview() {
  const sm = S.summary, last = sm.history.slice(-1)[0], urgent = (sm.by_severity.CRITICAL || 0) + (sm.by_severity.HIGH || 0);
  const tone = !sm.open ? "ok" : urgent ? "bad" : "warn";
  const msg = !last ? "Run your first scan to see how you are doing." : !sm.open ? "All clear. No open issues." : urgent ? `${urgent} serious issue${urgent > 1 ? "s" : ""} need attention` : `${sm.open} minor issue${sm.open > 1 ? "s" : ""} to review`;
  const fw = Object.entries(sm.by_framework), maxfw = Math.max(1, ...fw.map((x) => x[1]));
  const top = FINDINGS.filter((f) => f.status !== "resolved").slice(0, 5);
  return shell("overview", [
    h("div", {class: "top"}, h("div", {class: "grow"}, h("h1", {}, "Your compliance at a glance"), h("p", {class: "mut"}, `Last scan ${ago(last && last.t)} · checking ${S.settings.frameworks.map((f) => S.frameworks[f].name).join(", ")}`)),
      h("button", {class: "btn primary", onclick: scanNow, disabled: scanning}, scanning ? [h("span", {class: "spin"}), " Scanning…"] : "Scan now")),
    h("div", {class: "banner " + tone}, h("span", {style: "font-size:28px"}, tone === "ok" ? "✓" : "!"), h("div", {class: "grow"}, h("b", {}, msg)), sm.open ? h("button", {class: "btn", onclick: () => go("/findings")}, "Review issues") : null),
    h("div", {class: "grid g4"}, [["Open issues", sm.open - sm.awaiting_check], ["Serious (critical + high)", urgent], ["Waiting for re-check", sm.awaiting_check], ["Fixed", sm.resolved]].map(([l, n]) => h("div", {class: "card kpi"}, h("div", {class: "n"}, n), h("div", {class: "l"}, l)))),
    h("div", {class: "grid g2", style: "margin-top:16px"},
      h("div", {class: "card"}, h("h2", {}, "By severity"), h("div", {style: "display:flex;gap:20px;align-items:center"}, donut(sm.by_severity, SEVC, "Open issues by severity"),
        h("ul", {class: "legend"}, SEV.filter((s) => sm.by_severity[s]).map((s) => h("li", {}, h("i", {style: "background:" + SEVC[s]}), NICE[s] + " ", h("b", {}, sm.by_severity[s])))))),
      h("div", {class: "card"}, h("h2", {}, "Trend"), spark(sm.history.map((x) => x.open)), h("p", {class: "mut small"}, "Open issues after each scan"))),
    h("div", {class: "grid g2", style: "margin-top:16px"},
      h("div", {class: "card"}, h("h2", {}, "By framework"), fw.length ? fw.map(([k, v]) => h("div", {class: "bar"}, h("span", {}, S.frameworks[k].name), h("div", {class: "track"}, h("i", {style: `width:${100 * v / maxfw}%`})), h("b", {}, v))) : h("p", {class: "mut"}, "Nothing to show yet.")),
      h("div", {class: "card", style: "padding:6px 0"}, h("h2", {style: "padding:14px 16px 0"}, "Fix these first"), top.length ? top.map(rowFor) : h("div", {class: "empty"}, "Nothing urgent."))),
  ]);
}

/* ---------- issues ---------- */
const filt = {severity: "", status: "open", framework: "", q: ""};
function rowFor(f) {
  return h("a", {class: "row", href: "#/findings/" + f.key}, h("span", {class: "pill sev " + f.severity}, NICE[f.severity] || f.severity),
    h("div", {class: "grow"}, h("div", {class: "t"}, f.title), h("div", {class: "mut small"}, f.resource_arn || "Whole account")),
    f.auto_fix_available ? h("span", {class: "pill good"}, "1-click fix") : null, h("span", {class: "small st-" + f.status}, STATUS[f.status]));
}
function bulkFix(list) {
  let ok = false;
  const box = h("div", {class: "drawer", role: "dialog", "aria-label": "Fix automatically"}), close = () => { scrim.remove(); box.remove(); };
  const scrim = h("div", {class: "scrim", onclick: close});
  function draw(progress) {
    box.replaceChildren(h("h1", {style: "font-size:22px"}, `Fix ${list.length} issue${list.length > 1 ? "s" : ""} automatically`), h("p", {class: "mut"}, "Here is exactly what will change in your AWS account:"),
      ...list.map((f, i) => h("div", {class: "card", style: "margin-bottom:10px"}, h("div", {style: "display:flex;gap:8px;align-items:center"}, h("span", {class: "pill sev " + f.severity}, NICE[f.severity]), h("b", {}, f.title), h("span", {style: "flex:1"}), progress ? h("span", {class: "small"}, progress[i] || "…") : null),
        h("p", {class: "small", style: "margin:8px 0 0"}, f.auto_fix_preview))),
      h("label", {class: "small"}, h("input", {type: "checkbox", checked: ok, disabled: !!progress, onchange: (e) => { ok = e.target.checked; draw(); }}), " I understand these change my AWS account"),
      h("div", {style: "display:flex;gap:10px;margin-top:14px"}, h("button", {class: "btn good", disabled: !ok || !!progress, onclick: run}, "Apply all fixes"), h("button", {class: "btn", onclick: close}, progress ? "Close" : "Cancel")));
  }
  async function run() {
    const prog = []; draw(prog);
    for (let i = 0; i < list.length; i++) {
      try { await api(`/api/findings/${list[i].key}/resolve`, "POST", {mode: "auto"}); prog[i] = "✓ done"; } catch (e) { prog[i] = "✗ " + e.message.slice(0, 60); }
      draw(prog);
    }
    await refresh(); toast("Finished. Use Re-check on each issue to confirm."); route();
  }
  draw(); $("#app").append(scrim, box);
}
function findingsPage() {
  const rows = FINDINGS.filter((f) => (!filt.severity || f.severity === filt.severity) && (!filt.status || f.status === filt.status) && (!filt.framework || (f.frameworks || []).includes(filt.framework)) && (!filt.q || (f.title + (f.resource_arn || "")).toLowerCase().includes(filt.q.toLowerCase())));
  const chip = (group, val, label) => h("button", {class: "chip" + (filt[group] === val ? " on" : ""), onclick: () => { filt[group] = val; route(); }}, label);
  const multi = S.settings.frameworks.length > 1, auto = rows.filter((f) => f.auto_fix_available && f.status === "open");
  const search = h("input", {type: "text", placeholder: "Search issues…", value: filt.q, "aria-label": "Search issues", style: "margin-bottom:14px"});
  search.addEventListener("input", () => { filt.q = search.value; clearTimeout(window._t); window._t = setTimeout(async () => { await route(); const i = $("input[type=text]"); i.focus(); i.setSelectionRange(99, 99); }, 300); });
  return shell("findings", [
    h("div", {class: "top"}, h("div", {class: "grow"}, h("h1", {}, "Issues"), h("p", {class: "mut"}, "Everything the scan found, most serious first. Pick one to see why it matters and how to fix it."))),
    h("div", {class: "chips"}, chip("status", "open", "Needs attention"), chip("status", "awaiting_check", "Waiting for re-check"), chip("status", "resolved", "Fixed"), chip("status", "", "All")),
    h("div", {class: "chips"}, chip("severity", "", "Any severity"), SEV.slice(0, 4).map((s) => chip("severity", s, NICE[s])), multi ? S.settings.frameworks.map((f) => chip("framework", filt.framework === f ? "" : f, S.frameworks[f].name)) : null),
    auto.length ? h("div", {class: "card", style: "margin-bottom:14px;display:flex;gap:14px;align-items:center;border-color:var(--brand)"}, h("span", {style: "font-size:22px"}, "✨"), h("div", {style: "flex:1"}, h("b", {}, `${auto.length} issue${auto.length > 1 ? "s" : ""} can be fixed automatically`), h("div", {class: "small mut"}, "Review what will change, then fix them in one go.")), h("button", {class: "btn good", onclick: () => bulkFix(auto)}, "Review and fix")) : null,
    search,
    h("div", {class: "card", style: "padding:0"}, rows.length ? rows.map(rowFor) : h("div", {class: "empty"}, h("h2", {}, "Nothing here"), h("p", {}, filt.status === "open" ? "No open issues match. Nice work." : "No issues match these filters."))),
  ]);
}
async function detail(key) {
  let f;
  try { f = await api("/api/findings/" + key); } catch (e) { toast(e.message); return go("/findings"); }
  const close = () => { document.onkeydown = null; go("/findings"); };
  const reload = async (p) => { try { f = await p; await refresh(); FINDINGS = (await api("/api/findings")).findings; } catch (e) { toast(e.message); } draw(); };
  const box = h("div", {class: "drawer", role: "dialog", "aria-label": "Issue details"});
  let confirmed = false;
  const post = (mode) => reload(api(`/api/findings/${key}/resolve`, "POST", {mode}));
  const makeGuide = (e) => { spinner(e.target, "Writing…"); reload(api(`/api/findings/${key}/guide`, "POST")); };
  const recheck = (e) => { spinner(e.target); reload(api(`/api/findings/${key}/recheck`, "POST")); };
  function draw() {
    const g = (f.guide && f.guide.options) || [], steps = g.find((o) => o.mode === "manual"), script = g.find((o) => o.mode === "script");
    const fixes = f.status === "resolved" ? h("div", {class: "banner ok"}, h("b", {}, "This issue is fixed.")) : h("div", {},
      h("h2", {}, "How would you like to fix it?"),
      f.auto_fix_available ? h("div", {class: "card", style: "margin-bottom:12px;border-color:var(--brand)"}, h("h3", {}, "✨ Fix it for me"), h("p", {class: "small"}, f.auto_fix_preview),
        h("label", {class: "small"}, h("input", {type: "checkbox", checked: confirmed, onchange: (e) => { confirmed = e.target.checked; draw(); }}), " I understand this changes my AWS account"),
        h("div", {}, h("button", {class: "btn good", disabled: !confirmed, style: "margin-top:10px", onclick: () => post("auto")}, "Apply fix"))) : null,
      h("div", {class: "card", style: "margin-bottom:12px"}, h("h3", {}, "Step-by-step instructions"),
        steps ? [h("pre", {}, steps.body), h("button", {class: "btn sm", onclick: () => post("manual")}, "I've done these steps")] : h("button", {class: "btn sm", onclick: makeGuide}, "Show me the steps")),
      h("div", {class: "card", style: "margin-bottom:12px"}, h("h3", {}, "Run a script"), h("p", {class: "small mut"}, "Review it first. It has a dry-run switch and a way to undo it. Attesta never runs it for you."),
        script ? [h("pre", {}, script.body), script.rollback ? [h("p", {class: "small"}, h("b", {}, "Undo with:")), h("pre", {}, script.rollback)] : null,
          h("button", {class: "btn sm", onclick: () => { navigator.clipboard.writeText(script.body); toast("Script copied"); }}, "Copy script"), " ", h("button", {class: "btn sm", onclick: () => post("script")}, "I've run it")]
          : h("button", {class: "btn sm", onclick: makeGuide}, "Prepare a script")),
      S.settings.github_repo && g.length ? h("div", {class: "card", style: "margin-bottom:12px"}, h("h3", {}, "Send to my team as a pull request"), f.pr_url ? h("a", {href: f.pr_url, target: "_blank", rel: "noopener"}, f.pr_url) : h("button", {class: "btn sm", onclick: () => post("pr")}, "Open pull request")) : null,
      f.status === "awaiting_check" ? h("div", {class: "banner warn"}, h("div", {class: "grow"}, h("b", {}, "Done? Let's confirm it worked."), h("div", {class: "small"}, f.check_note || "We will check the current state.")), h("button", {class: "btn", onclick: recheck}, "Re-check now"))
        : h("button", {class: "btn", onclick: recheck}, "Re-check this issue"));
    box.replaceChildren(
      h("div", {style: "display:flex;gap:10px;align-items:center;margin-bottom:14px"}, h("span", {class: "pill sev " + f.severity}, NICE[f.severity]), h("span", {class: "pill st-" + f.status}, STATUS[f.status]), h("span", {style: "flex:1"}), h("button", {class: "btn sm", onclick: close}, "Close")),
      h("h1", {style: "font-size:22px"}, f.title), h("p", {class: "mut small"}, f.resource_arn || "Whole account"),
      h("div", {class: "card", style: "margin:16px 0"}, h("h3", {}, "What we found"), h("p", {}, f.description || "No description provided.")),
      h("div", {class: "card", style: "margin-bottom:16px"}, h("h3", {}, "Why it matters"), h("p", {}, f.why || "This issue has not been ranked yet. It will be explained after the next scan."),
        f.frameworks && f.frameworks.length ? h("p", {class: "small mut"}, "Relevant to: " + f.frameworks.map((x) => S.frameworks[x].name).join(", ")) : null),
      fixes, h("h2", {style: "margin-top:22px"}, "History"),
      h("div", {class: "tl"}, (f.history || []).slice().reverse().map((x) => h("div", {}, h("b", {}, x.event.replace(/_/g, " ")), " ", h("span", {class: "mut small"}, ago(x.t) + (x.detail ? " · " + x.detail : ""))))));
  }
  draw(); $("#app").append(h("div", {class: "scrim", onclick: close}), box);
  document.onkeydown = (e) => { if (e.key === "Escape") close(); };
}

/* ---------- reports ---------- */
function reports() {
  const holder = h("div", {class: "card"}, h("p", {class: "mut"}, "Pick a framework and create a draft summary an auditor can read. Every statement cites the issues behind it."));
  const sel = h("select", {"aria-label": "Framework", style: "max-width:260px"}, S.settings.frameworks.map((f) => h("option", {value: f}, S.frameworks[f].name)));
  const th = (x) => h("th", {style: "text-align:left;padding:8px;border-bottom:1px solid var(--line)"}, x);
  const make = async (e) => {
    spinner(e.target, "Drafting…");
    try {
      const r = await api("/api/evidence?framework=" + sel.value);
      holder.replaceChildren(h("h2", {}, S.frameworks[sel.value].name + " evidence draft"),
        r.entries.length ? h("table", {style: "width:100%;border-collapse:collapse"}, h("tr", {}, ["Control", "What we can show", "Reference"].map(th)),
          r.entries.map((x) => h("tr", {}, h("td", {style: "padding:8px;vertical-align:top;white-space:nowrap"}, h("b", {}, x.control_id), h("div", {class: "small mut"}, r.controls[x.control_id])), h("td", {style: "padding:8px"}, x.narrative),
            h("td", {style: "padding:8px"}, x.delivery_ref ? h("a", {href: x.delivery_ref, target: "_blank", rel: "noopener"}, "link") : x.finding_ids.length + " issue(s)")))) : h("p", {}, "No evidence to draft yet. Run a scan first."),
        h("p", {class: "small mut"}, "Draft for review. This is not a compliance certification."), h("button", {class: "btn", onclick: () => window.print()}, "Print or save as PDF"));
    } catch (er) { toast(er.message); }
    e.target.textContent = "Create draft";
  };
  return shell("reports", [h("div", {class: "top"}, h("div", {class: "grow"}, h("h1", {}, "Reports"), h("p", {class: "mut"}, "Evidence drafts for your audit."))), h("div", {style: "display:flex;gap:10px;margin-bottom:16px"}, sel, h("button", {class: "btn primary", onclick: make}, "Create draft")), holder]);
}

/* ---------- settings ---------- */
function checkRow(c, after) {
  const row = h("div", {class: "check"}, h("span", {class: "dot " + (c.ok ? "ok" : "no")}, c.ok ? "✓" : "!"), h("div", {style: "flex:1"}, h("b", {}, c.title), h("div", {class: "small mut"}, c.detail)));
  if (c.fix) row.append(h("button", {class: "btn sm", onclick: async (e) => {
    spinner(e.target);
    try { await api("/api/setup/fix", "POST", {fix: c.fix}); toast("Done. It can take a few minutes to take effect."); (after || route)(); } catch (er) { toast(er.message); e.target.textContent = "Try again"; }
  }}, c.fix === "enable_config" ? "Turn on for me" : "Turn on checks"));
  return row;
}
function frameworkPicker(selected, onchange) {
  const cur = new Set(selected), wrap = h("div", {class: "opts"});
  const draw = () => wrap.replaceChildren(...Object.entries(S.frameworks).map(([k, f]) => h("button", {class: "opt" + (cur.has(k) ? " on" : ""), role: "checkbox", "aria-checked": String(cur.has(k)),
    onclick: () => { cur.has(k) ? cur.delete(k) : cur.add(k); if (!cur.size) cur.add(k); draw(); onchange([...cur]); }}, h("div", {class: "h"}, f.name, h("span", {class: "tick"}, cur.has(k) ? "✓" : "")), h("div", {class: "small mut"}, f.blurb))));
  draw(); return wrap;
}
function autoPicker(val, onchange) {
  const o = [["ask", "Always ask me first", "Attesta shows the fix and waits for you to approve it."], ["safe", "Fix safe things automatically", "Only well-understood fixes (like blocking a public storage bucket) are applied as soon as they are found. Every change is recorded in the issue history."]];
  const wrap = h("div", {class: "opts"}); let cur = val;
  const draw = () => wrap.replaceChildren(...o.map(([k, t, d]) => h("button", {class: "opt" + (cur === k ? " on" : ""), role: "radio", "aria-checked": String(cur === k), onclick: () => { cur = k; draw(); onchange(k); }}, h("div", {class: "h"}, t, h("span", {class: "tick"}, cur === k ? "✓" : "")), h("div", {class: "small mut"}, d))));
  draw(); return wrap;
}
function settingsPage() {
  const s = S.settings, save = async (patch, msg) => { try { await api("/api/settings", "PUT", patch); await refresh(); toast(msg || "Saved"); route(); } catch (e) { toast(e.message); } };
  const label = {off: "Off (only when I press Scan now)", "1h": "Every hour", "6h": "Every 6 hours", "24h": "Once a day"};
  const email = h("input", {type: "email", value: s.notify_email, placeholder: "you@example.com", "aria-label": "Notification email"});
  const repo = h("input", {type: "text", value: s.github_repo, placeholder: "owner/name", "aria-label": "GitHub repository"});
  const tok = h("input", {type: "password", placeholder: "Paste a token (stored securely, never shown again)", "aria-label": "GitHub token", autocomplete: "off"});
  const checks = h("div", {}, h("p", {class: "mut"}, "Checking…"));
  const load = () => api("/api/setup/check", "POST").then((r) => checks.replaceChildren(...r.checks.map((c) => checkRow(c, load)))).catch((e) => checks.replaceChildren(h("p", {}, e.message)));
  load();
  const card = (title, ...kids) => h("div", {class: "card", style: "margin-bottom:16px"}, h("h2", {}, title), kids);
  return shell("settings", [
    h("div", {class: "top"}, h("div", {class: "grow"}, h("h1", {}, "Settings"), h("p", {class: "mut"}, "Changes apply to the next scan."))),
    card("What to check", frameworkPicker(s.frameworks, (v) => save({frameworks: v}, "Updated. Use the checklist below to turn on any missing checks."))),
    card("How often to scan", h("select", {"aria-label": "Scan schedule", onchange: (e) => save({scan_every: e.target.value})}, S.intervals.map((i) => h("option", {value: i, selected: i === s.scan_every}, label[i])))),
    card("When something can be fixed automatically", autoPicker(s.auto_fix, (v) => save({auto_fix: v}))),
    card("Alerts", h("label", {class: "f"}, "Email me about new serious issues"), email, h("button", {class: "btn sm", style: "margin-top:10px", onclick: () => save({notify_email: email.value.trim()}, "Saved. Check your inbox to confirm.")}, "Save email")),
    card("GitHub (optional)", h("p", {class: "small mut"}, "Lets you send fixes to your team as pull requests."), h("label", {class: "f"}, "Repository"), repo, h("label", {class: "f"}, "Access token"), tok,
      h("button", {class: "btn sm", style: "margin-top:10px", onclick: async () => { try { if (tok.value) await api("/api/github-token", "PUT", {token: tok.value.trim()}); await api("/api/settings", "PUT", {github_repo: repo.value.trim()}); await refresh(); toast("GitHub settings saved"); route(); } catch (e) { toast(e.message); } }}, "Save GitHub settings")),
    card("Setup checklist", checks, h("button", {class: "btn sm", onclick: () => go("/setup")}, "Run the setup guide again")),
  ]);
}

/* ---------- setup wizard ---------- */
function wizard() {
  let step = Number(new URLSearchParams(location.search).get("step") || 0);
  const d = {frameworks: S.settings.frameworks, scan_every: S.settings.scan_every === "off" ? "1h" : S.settings.scan_every, auto_fix: S.settings.auto_fix}, N = 5, box = h("div", {class: "wiz"});
  const nav = (next, back = true, label = "Continue") => h("div", {class: "actions"}, back ? h("button", {class: "btn", onclick: () => { step--; draw(); }}, "Back") : h("span"), h("button", {class: "btn primary", onclick: next}, label));
  const advance = (patch) => async () => { try { await api("/api/settings", "PUT", patch()); step++; draw(); } catch (e) { toast(e.message); } };
  function draw() {
    const dots = h("div", {class: "steps"}, [...Array(N)].map((_, i) => h("i", {class: i <= step ? "on" : ""})));
    let body;
    if (step === 0) body = [h("h1", {}, "Welcome to Attesta"), h("p", {class: "mut"}, "In a few quick steps we will set up automatic checks on your AWS account, explain every problem in plain language, and help you fix them. Nothing changes in your account without your say-so."), nav(() => { step++; draw(); }, false, "Get started")];
    if (step === 1) body = [h("h1", {}, "What do you need to comply with?"), h("p", {class: "mut"}, "Pick everything that applies. You can change this later."), frameworkPicker(d.frameworks, (v) => d.frameworks = v), nav(advance(() => ({frameworks: d.frameworks})))];
    if (step === 2) {
      const list = h("div", {}, h("p", {class: "mut"}, h("span", {class: "spin"}), " Checking your account…"));
      const load = () => api("/api/setup/check", "POST").then((r) => list.replaceChildren(...r.checks.map((c) => checkRow(c, load)), h("button", {class: "btn sm", style: "margin-top:12px", onclick: load}, "Check again"))).catch((e) => list.replaceChildren(h("p", {}, e.message)));
      body = [h("h1", {}, "Connect to your account"), h("p", {class: "mut"}, "We make sure the right AWS services are switched on. Where something is missing, we can turn it on for you."), list, nav(() => { step++; draw(); })];
      setTimeout(load);
    }
    if (step === 3) body = [h("h1", {}, "How should we work?"), h("h3", {style: "margin-top:18px"}, "Scan"),
      h("select", {"aria-label": "Schedule", onchange: (e) => d.scan_every = e.target.value}, [["1h", "Every hour (recommended)"], ["6h", "Every 6 hours"], ["24h", "Once a day"], ["off", "Only when I ask"]].map(([v, l]) => h("option", {value: v, selected: v === d.scan_every}, l))),
      h("h3", {style: "margin-top:22px"}, "When a problem has a safe fix"), autoPicker(d.auto_fix, (v) => d.auto_fix = v), nav(advance(() => ({scan_every: d.scan_every, auto_fix: d.auto_fix})))];
    if (step === 4) {
      const em = h("input", {type: "email", placeholder: "you@example.com (optional)", "aria-label": "Email"});
      body = [h("h1", {}, "Almost done"), h("p", {class: "mut"}, "Want an email when something serious shows up?"), em,
        nav(async (e) => { spinner(e.target, "Starting…"); try { if (em.value.trim()) await api("/api/settings", "PUT", {notify_email: em.value.trim()}); await api("/api/setup/complete", "POST"); await refresh(); await api("/api/scan", "POST"); toast("All set. Your first scan is running."); go("/overview"); } catch (er) { toast(er.message); e.target.textContent = "Start my first scan"; } }, true, "Start my first scan")];
    }
    box.replaceChildren(dots, ...body);
  }
  draw(); return box;
}

/* ---------- router ---------- */
async function route() {
  const path = location.hash.replace(/^#/, "") || "/overview";
  try {
    if (!S.settings) await refresh();
    if (!S.settings.setup_complete || path === "/setup") return render(wizard());
    FINDINGS = (await api("/api/findings")).findings;
    const m = path.match(/^\/findings\/([0-9a-f]+)$/);
    if (path === "/overview") render(overview());
    else if (path === "/reports") render(reports());
    else if (path === "/settings") render(settingsPage());
    else { render(findingsPage()); if (m) detail(m[1]); }
  } catch (e) { $("#app").replaceChildren(h("div", {class: "empty"}, h("h2", {}, "Something went wrong"), h("p", {}, e.message), h("button", {class: "btn", onclick: () => location.reload()}, "Reload"))); }
}
(async () => {
  // No config.json (for example on a static demo host) means demo mode with sample data.
  CFG = {demo: true};
  if (!new URLSearchParams(location.search).has("demo")) { try { CFG = await (await fetch("config.json")).json(); } catch { CFG = {demo: true}; } }
  if (CFG.demo) await new Promise((res) => document.head.append(Object.assign(document.createElement("script"), {src: "demo.js", onload: res})));
  const code = new URLSearchParams(location.search).get("code");
  if (code) { await tokenCall({grant_type: "authorization_code", code, code_verifier: sessionStorage.getItem("pkce")}); history.replaceState({}, "", "/"); }
  await token();
  addEventListener("hashchange", route); route();
})();
