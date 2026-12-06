"""Run record plus Markdown and HTML dashboard rendering (no external assets)."""
from __future__ import annotations

import html
import math
from dataclasses import dataclass, field

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
SEV_COLOR = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#ca8a04", "LOW": "#2563eb", "INFORMATIONAL": "#6b7280"}
CLS_COLOR = {"managed_code": "#16a34a", "managed_drifted": "#d97706", "unmanaged": "#7c3aed"}
STATUS_COLOR = {"completed": "#16a34a", "rejected": "#6b7280", "timed_out": "#d97706",
                "budget_exceeded": "#d97706", "failed": "#dc2626"}
STATUS_TEXT = {
    "completed": "Run completed.",
    "rejected": "Approval was rejected. Nothing was delivered.",
    "timed_out": "Approval timed out. Nothing was delivered.",
    "budget_exceeded": "The run budget was exhausted. Nothing further was delivered.",
    "failed": "The run failed. Nothing was delivered.",
}


@dataclass
class RunRecord:
    run_id: str
    status: str
    framework: str = "soc2"
    model_id: str = ""
    findings: list = field(default_factory=list)      # list[Finding]
    classes: dict = field(default_factory=dict)       # finding id -> Classification/str
    confidence: dict = field(default_factory=dict)    # finding id -> str
    ranked: list = field(default_factory=list)        # list[RankedFinding]
    proposals: dict = field(default_factory=dict)     # finding id -> list[Proposal]
    decisions: dict = field(default_factory=dict)     # finding id -> mode
    deliveries: dict = field(default_factory=dict)    # finding id -> url
    evidence: list = field(default_factory=list)      # list[EvidenceEntry]
    notes: list = field(default_factory=list)
    budget: dict = field(default_factory=dict)


def _counts(run):
    sev = {s: 0 for s in SEV_ORDER}
    for f in run.findings:
        sev[f.severity if f.severity in sev else "INFORMATIONAL"] += 1
    cls: dict[str, int] = {}
    for f in run.findings:
        k = str(run.classes.get(f.id, "unmanaged"))
        cls[k] = cls.get(k, 0) + 1
    return sev, cls


def render_report(run: RunRecord) -> str:
    sev, cls = _counts(run)
    b = run.budget
    L = [f"# Attesta report {run.run_id}", "", f"**Status:** {run.status}. {STATUS_TEXT.get(run.status, '')}",
         f"**Framework:** {run.framework}  ", f"**Model:** {run.model_id}  ",
         f"**Tokens:** {b.get('tokens', 0)} of {b.get('max_tokens', 0)}; steps {b.get('steps', 0)} of {b.get('max_steps', 0)}", "",
         "## Findings", "", "| Severity | Count |", "|---|---|"]
    L += [f"| {s} | {n} |" for s, n in sev.items()]
    L += ["", "## Ranked findings", ""]
    by_id = {f.id: f for f in run.findings}
    for r in run.ranked:
        f = by_id.get(r.finding_id)
        c = run.classes.get(r.finding_id, "unmanaged")
        L.append(f"{r.rank}. **{f.title if f else r.finding_id}** ({f.severity if f else '?'}) "
                 f"- classification: {c}, confidence: {run.confidence.get(r.finding_id, 'medium')}. {r.reason}")
        mode = run.decisions.get(r.finding_id)
        if mode:
            L.append(f"   - chosen mode: {mode}; delivery: {run.deliveries.get(r.finding_id, 'in report')}")
    if run.status != "completed" or not run.decisions:
        L += ["", "Nothing was delivered." if not run.deliveries else ""]
    L += ["", "## Evidence", ""]
    L += [f"- **{e.control_id}**: {e.narrative} (findings: {', '.join(e.finding_ids)}; ref: {e.delivery_ref or 'n/a'})" for e in run.evidence] or ["No evidence drafted."]
    if run.notes:
        L += ["", "## Notes", ""] + [f"- {n}" for n in run.notes]
    return "\n".join(L) + "\n"


def _donut(data: dict[str, int], colors: dict[str, str]) -> str:
    total = sum(data.values()) or 1
    r, cx, a0, parts = 52, 70, -math.pi / 2, []
    for k, v in data.items():
        if not v:
            continue
        a1 = a0 + 2 * math.pi * v / total
        if v == total:
            parts.append(f'<circle cx="{cx}" cy="{cx}" r="{r}" fill="none" stroke="{colors.get(k, "#888")}" stroke-width="20"><title>{html.escape(k)}: {v}</title></circle>')
        else:
            x0, y0, x1, y1 = cx + r * math.cos(a0), cx + r * math.sin(a0), cx + r * math.cos(a1), cx + r * math.sin(a1)
            large = 1 if a1 - a0 > math.pi else 0
            parts.append(f'<path d="M{x0:.1f} {y0:.1f} A{r} {r} 0 {large} 1 {x1:.1f} {y1:.1f}" fill="none" stroke="{colors.get(k, "#888")}" stroke-width="20"><title>{html.escape(k)}: {v}</title></path>')
        a0 = a1
    return f'<svg viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="breakdown"><text x="70" y="76" text-anchor="middle" font-size="22" fill="currentColor">{sum(data.values())}</text>{"".join(parts)}</svg>'


def _legend(data, colors):
    return "".join(f'<li><i style="background:{colors.get(k, "#888")}"></i>{html.escape(k.replace("_", " "))} <b>{v}</b></li>' for k, v in data.items() if v)


def _bar(label, value, maximum, color):
    pct = 0 if not maximum else min(100, 100 * value / maximum)
    return (f'<div class="bar"><span>{html.escape(label)}</span><div class="track"><div style="width:{pct:.0f}%;background:{color}"></div></div>'
            f'<b>{value:,} / {maximum:,}</b></div>')


def render_html(run: RunRecord) -> str:
    e = html.escape
    sev, cls = _counts(run)
    b = run.budget
    by_id = {f.id: f for f in run.findings}
    cards = []
    for r in run.ranked:
        f = by_id.get(r.finding_id)
        if not f:
            continue
        c = str(run.classes.get(f.id, "unmanaged"))
        props = "".join(
            f'<details><summary><span class="chip">{e(p.mode)}</span>{" <span class=chip>chosen</span>" if run.decisions.get(f.id) == p.mode else ""}'
            f'{" " + e(p.variant) if p.variant else ""}</summary><pre>{e(p.body)}</pre>'
            f'{"<p><b>Rollback</b></p><pre>" + e(p.rollback) + "</pre>" if p.rollback else ""}'
            f'{"<p>Plan: " + e(p.plan_summary) + "</p>" if p.plan_summary else ""}</details>'
            for p in run.proposals.get(f.id, []))
        pr = run.deliveries.get(f.id)
        cards.append(
            f'<article class="card" data-sev="{e(f.severity)}" id="f{r.rank}">'
            f'<header><span class="rank">#{r.rank}</span><h3>{e(f.title)}</h3>'
            f'<span class="sev" style="background:{SEV_COLOR.get(f.severity, "#6b7280")}">{e(f.severity)}</span></header>'
            f'<p class="why">{e(r.reason)}</p>'
            f'<p><span class="chip" style="border-color:{CLS_COLOR.get(c, "#888")};color:{CLS_COLOR.get(c, "#888")}">{e(c.replace("_", " "))}</span> '
            f'<span class="chip">confidence: {e(run.confidence.get(f.id, "medium"))}</span> '
            f'<span class="muted">{e(f.resource_arn or "account-level")}</span></p>'
            f'{props}{"<p>PR: <a href=" + chr(34) + e(pr) + chr(34) + ">" + e(pr) + "</a></p>" if pr else ""}</article>')
    ev = "".join(f'<tr><td>{e(x.control_id)}</td><td>{e(x.narrative)}</td><td>{e(", ".join(x.finding_ids))}</td><td>{e(x.delivery_ref or "n/a")}</td></tr>' for x in run.evidence)
    notes = "".join(f"<li>{e(n)}</li>" for n in run.notes)
    filters = "".join(f'<button data-f="{s}" style="--c:{SEV_COLOR[s]}">{s.title()} ({n})</button>' for s, n in sev.items() if n)
    st = run.status
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Attesta report {e(run.run_id)}</title><style>
:root{{--bg:#f8fafc;--fg:#0f172a;--card:#fff;--line:#e2e8f0;--mut:#64748b}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0b1120;--fg:#e2e8f0;--card:#111a2e;--line:#243049;--mut:#94a3b8}}}}
*{{box-sizing:border-box}}html{{scroll-behavior:smooth;scroll-padding-top:64px}}
body{{margin:0;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}}
nav{{position:sticky;top:0;z-index:5;display:flex;gap:4px;align-items:center;padding:10px 20px;background:var(--card);border-bottom:1px solid var(--line)}}
nav b{{margin-right:auto;font-size:17px}}nav a{{color:var(--fg);text-decoration:none;padding:6px 12px;border-radius:8px}}nav a:hover{{background:var(--line)}}
main{{max-width:1000px;margin:0 auto;padding:20px}}section{{margin-bottom:36px}}
.banner{{padding:12px 16px;border-radius:10px;color:#fff;background:{STATUS_COLOR.get(st, "#6b7280")};font-weight:600}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin-top:16px}}
.panel,.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}}
.panel{{display:flex;gap:16px;align-items:center}}.panel h4{{margin:0 0 6px}}
ul.legend{{list-style:none;margin:0;padding:0}}ul.legend i{{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}}
.bar{{display:grid;grid-template-columns:70px 1fr auto;gap:8px;align-items:center;margin:6px 0;font-size:13px}}
.track{{height:10px;background:var(--line);border-radius:5px;overflow:hidden}}.track div{{height:100%}}
.card{{margin:12px 0;border-left:5px solid var(--line)}}.card header{{display:flex;gap:10px;align-items:center}}.card h3{{margin:0;flex:1;font-size:16px}}
.rank{{font-weight:700;color:var(--mut)}}.sev{{color:#fff;font-size:12px;padding:2px 10px;border-radius:99px}}
.chip{{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:99px;padding:1px 10px;margin-right:4px}}
.muted,.why{{color:var(--mut)}}pre{{background:var(--bg);padding:10px;border-radius:8px;overflow:auto;font-size:13px}}
details{{margin:6px 0}}summary{{cursor:pointer}}
.filters button{{border:1px solid var(--c,var(--line));background:none;color:var(--fg);padding:4px 12px;margin:0 6px 6px 0;border-radius:99px;cursor:pointer}}
.filters button.on{{background:var(--c,var(--line));color:#fff}}
table{{width:100%;border-collapse:collapse}}td,th{{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}}
</style></head><body>
<nav><b>Attesta</b><a href="#overview">Overview</a><a href="#findings">Findings</a><a href="#evidence">Evidence</a><a href="#log">Run log</a></nav>
<main>
<section id="overview"><div class="banner">{e(st.replace("_", " ").title())}: {e(STATUS_TEXT.get(st, ""))}</div>
<div class="grid">
<div class="panel">{_donut(sev, SEV_COLOR)}<div><h4>By severity</h4><ul class="legend">{_legend(sev, SEV_COLOR)}</ul></div></div>
<div class="panel">{_donut(cls, CLS_COLOR)}<div><h4>By class</h4><ul class="legend">{_legend(cls, CLS_COLOR)}</ul></div></div>
<div class="panel" style="display:block"><h4>Budget</h4>{_bar("tokens", b.get("tokens", 0), b.get("max_tokens", 0), "#2563eb")}{_bar("steps", b.get("steps", 0), b.get("max_steps", 0), "#7c3aed")}<p class="muted">Model: {e(run.model_id)} &middot; Framework: {e(run.framework)}</p></div>
</div></section>
<section id="findings"><h2>Ranked findings</h2><div class="filters"><button data-f="ALL" class="on">All ({len(run.ranked)})</button>{filters}</div>{"".join(cards) or "<p>No findings.</p>"}</section>
<section id="evidence"><h2>Evidence</h2>{"<table><tr><th>Control</th><th>Narrative</th><th>Findings</th><th>Ref</th></tr>" + ev + "</table>" if ev else "<p>No evidence drafted.</p>"}</section>
<section id="log"><h2>Run log</h2><p>Run <code>{e(run.run_id)}</code>. {e(STATUS_TEXT.get(st, ""))}</p><ul>{notes or "<li>No notes.</li>"}</ul></section>
</main><script>
document.querySelectorAll(".filters button").forEach(function(b){{b.onclick=function(){{
document.querySelectorAll(".filters button").forEach(function(x){{x.classList.remove("on")}});b.classList.add("on");
document.querySelectorAll(".card").forEach(function(c){{c.style.display=(b.dataset.f==="ALL"||c.dataset.sev===b.dataset.f)?"":"none"}})}}}});
</script></body></html>"""
