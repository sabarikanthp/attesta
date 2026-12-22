import json

import pytest

from attesta import api, jobs, service, settings as cfg
from attesta.exposure import findings as fx
from attesta.exposure.models import Asset, Cve
from attesta.exposure.templates import TemplateIndex
from attesta.store import MemoryStore
from attesta.validate_ids import safe_id

NOW = service.now()


class Lam:
    def __init__(self, reply=None):
        self.calls, self.reply = [], reply

    def invoke(self, FunctionName, Payload, InvocationType="RequestResponse"):
        self.calls.append((FunctionName, InvocationType, json.loads(Payload)))
        body = json.dumps(self.reply or {}).encode()
        return {"Payload": type("P", (), {"read": lambda self_: body})()}


def deps(store=None, lam=None):
    return {"store": store or MemoryStore(), "clients": None, "lam": lam or Lam()}


def seed(store):
    ok = Asset("a1", "alb", "web.example.com", None, "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc", True, "", {"software": [], "ports": [], "tls": {}}, NOW, NOW)
    out = Asset("a2", "route53", "docs.example.com", None, None, False, "points outside this account", None, NOW, 0)
    gone = Asset("a3", "alb", "old.example.com", None, None, True, "", None, 1, 1)
    store.put("ASSET", "a1", ok.to_dict()); store.put("ASSET", "a2", out.to_dict()); store.put("ASSET", "a3", {**gone.to_dict(), "gone": True})
    return ok, out


def finding(store, asset, key, conf="confirmed", cve=None, **kw):
    item = fx.upsert(store, asset=asset, key=key, title=key, severity="HIGH", confidence=conf, description="", why="", cve=cve, evidence=kw.pop("evidence", {}), now=NOW)
    return item, safe_id(item["id"])


def test_exposure_route_shape():
    s = MemoryStore(); cfg.save(s, {"external_scan": True})
    ok, _ = seed(s); finding(s, ok, "x")
    s.put("FEED", "kev", {"last_success": NOW, "last_error": "", "count": 5, "cursor": None})
    s.put("FEED", "nvd", {"last_success": NOW - 10 * 3600, "last_error": "boom", "count": 0, "cursor": 1})
    s.put("XSCAN", f"{NOW:012d}", {"t": NOW, "open": 1, "confirmed": 1, "possible": 0})
    out = api.route("GET", "/api/exposure", {}, {}, deps(s))
    assert out["enabled"] is True and out["summary"]["open"] == 1
    assert out["assets"] == {"total": 2, "in_scope": 1, "unverified": 1, "by_kind": {"alb": 1, "route53": 1}}
    assert out["feeds"]["kev"]["stale"] is False and out["feeds"]["nvd"]["stale"] is True and out["feeds"]["epss"]["stale"] is True
    assert out["feeds"]["nvd"]["last_error"] == "boom" and out["history"] == [{"t": NOW, "open": 1, "confirmed": 1, "possible": 0}]


def test_assets_route_lists_scope_reason_and_finding_counts_without_gone_assets():
    s = MemoryStore(); cfg.save(s, {"confirmed_assets": ["docs.example.com"]})
    ok, _ = seed(s); finding(s, ok, "x")
    accepted, _ = finding(s, ok, "y")
    s.put("FINDING", safe_id(accepted["id"]), fx.accept(accepted, "known", 7, NOW))  # accepted risk is not an open issue
    rows = {r["host"]: r for r in api.route("GET", "/api/assets", {}, {}, deps(s))["assets"]}
    assert set(rows) == {"web.example.com", "docs.example.com"}
    assert rows["web.example.com"]["findings"] == 1 and rows["docs.example.com"]["reason"] == "points outside this account"
    assert rows["docs.example.com"]["confirmed"] is True and rows["web.example.com"]["confirmed"] is False


def test_confirm_and_unconfirm_asset_updates_settings():
    s = MemoryStore()
    from attesta.exposure.models import asset_id  # API asset ids are 24 hex characters, so store the asset under a real one
    aid = asset_id("docs.example.com")
    s.put("ASSET", aid, Asset(aid, "route53", "docs.example.com", None, None, False, "points outside this account", None, NOW, 0).to_dict())
    assert api.route("POST", f"/api/assets/{aid}/confirm", {}, {}, deps(s))["confirmed_assets"] == ["docs.example.com"]
    assert cfg.load(s)["confirmed_assets"] == ["docs.example.com"]
    assert api.route("POST", f"/api/assets/{aid}/unconfirm", {}, {}, deps(s))["confirmed_assets"] == []


def test_confirm_rejects_unknown_asset_and_assets_already_in_the_account():
    s = MemoryStore()
    from attesta.exposure.models import asset_id
    aid = asset_id("web.example.com")
    s.put("ASSET", aid, Asset(aid, "alb", "web.example.com", None, None, True, "", None, NOW, 0).to_dict())
    with pytest.raises(ValueError):
        api.route("POST", "/api/assets/" + "0" * 24 + "/confirm", {}, {}, deps(s))
    with pytest.raises(ValueError):
        api.route("POST", f"/api/assets/{aid}/confirm", {}, {}, deps(s))


def test_scan_route_requires_setting_on_then_starts_scanner(monkeypatch):
    s = MemoryStore(); lam = Lam()
    monkeypatch.setenv("SCANNER_FN", "scanner-fn")
    with pytest.raises(ValueError, match="turn on the external scan"):
        api.route("POST", "/api/exposure/scan", {}, {}, deps(s, lam))
    cfg.save(s, {"external_scan": True})
    assert api.route("POST", "/api/exposure/scan", {}, {}, deps(s, lam)) == {"started": True}
    assert lam.calls == [("scanner-fn", "Event", {"mode": "daily"})]


def test_scan_route_without_scanner_function_explains(monkeypatch):
    s = MemoryStore(); cfg.save(s, {"external_scan": True})
    monkeypatch.delenv("SCANNER_FN", raising=False)
    with pytest.raises(ValueError, match="scanner is not deployed"):
        api.route("POST", "/api/exposure/scan", {}, {}, deps(s))


def test_threats_outcome_labels_and_order():
    s = MemoryStore(); ok, _ = seed(s)
    for c in (Cve("CVE-2099-0001", "kev one", True, 0.9, 9.8, (), 5), Cve("CVE-2099-0002", "plain", False, 0.2, 7.5, (), 9),
              Cve("CVE-2099-0003", "poss", False, 0.3, 8.0, (), 7)):
        s.put("CVE", c.id, c.to_dict())
    finding(s, ok, "CVE-2099-0001", cve="CVE-2099-0001"); finding(s, ok, "CVE-2099-0003", conf="possible", cve="CVE-2099-0003")
    rows = api.route("GET", "/api/threats", {}, {}, deps(s))["cves"]
    assert [r["id"] for r in rows] == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]  # KEV first, then newest
    out = {r["id"]: r for r in rows}
    assert out["CVE-2099-0001"]["outcome"] == "confirmed" and out["CVE-2099-0003"]["outcome"] == "possible" and out["CVE-2099-0002"]["outcome"] == "no_match"
    assert out["CVE-2099-0001"]["hosts"] == ["web.example.com"]


def test_resolve_accept_route_passes_reason_and_days():
    s = MemoryStore(); ok, _ = seed(s); _, key = finding(s, ok, "x")
    out = api.route("POST", f"/api/findings/{key}/resolve", {"mode": "accept", "reason": "patched next sprint", "days": 7}, {}, deps(s))
    assert out["status"] == "accepted" and out["accepted"]["reason"] == "patched next sprint"
    with pytest.raises(ValueError):
        api.route("POST", f"/api/findings/{key}/resolve", {"mode": "accept", "reason": "", "days": 7}, {}, deps(s))


def test_recheck_route_for_external_finding_asks_the_scanner(monkeypatch):
    s = MemoryStore(); ok, _ = seed(s); _, key = finding(s, ok, "demo-admin-panel", evidence={"template_id": "demo-admin-panel"})
    monkeypatch.setenv("SCANNER_FN", "scanner-fn")
    lam = Lam({"result": True})
    out = api.route("POST", f"/api/findings/{key}/recheck", {}, {}, deps(s, lam))
    assert out["status"] == "resolved" and lam.calls == [("scanner-fn", "RequestResponse", {"mode": "recheck", "finding_key": key})]


def test_recheck_route_without_scanner_gives_no_result(monkeypatch):
    s = MemoryStore(); ok, _ = seed(s); _, key = finding(s, ok, "x")
    monkeypatch.delenv("SCANNER_FN", raising=False)
    assert api.route("POST", f"/api/findings/{key}/recheck", {}, {}, deps(s))["status"] == "open"


# ---- Lambda handlers ----

def test_feeds_handler_chunks_pairs_by_ten(monkeypatch):
    lam, store = Lam(), MemoryStore()
    monkeypatch.setenv("SCANNER_FN", "scanner-fn")
    seen = {}

    def fake_run_feeds(store_, http, invoke_scanner, notify, now, bedrock, guardrail=None, force=False, api_key=None):
        seen["force"] = force
        invoke_scanner([{"asset_id": f"a{i}", "cve": "CVE-2099-0001", "templates": ["t"]} for i in range(25)])
        return {"queued": 25}

    monkeypatch.setattr(jobs.matching, "run_feeds", fake_run_feeds)
    out = jobs.feeds_handler({"force": True}, deps={"store": store, "lam": lam, "bedrock": object(), "sns": None, "http": object()})
    assert out == {"queued": 25} and seen["force"] is True
    assert [(c[1], c[2]["mode"], len(c[2]["pairs"])) for c in lam.calls] == [("Event", "matches", 10), ("Event", "matches", 10), ("Event", "matches", 5)]


def test_feeds_handler_without_scanner_function_drops_pairs_quietly(monkeypatch):
    lam = Lam()
    monkeypatch.delenv("SCANNER_FN", raising=False)
    monkeypatch.setattr(jobs.matching, "run_feeds", lambda store, http, inv, notify, now, bedrock, **kw: inv([{"asset_id": "a"}]) or {"ok": 1})
    assert jobs.feeds_handler({}, deps={"store": MemoryStore(), "lam": lam, "bedrock": None, "sns": None, "http": None}) == {"ok": 1}
    assert lam.calls == []


def test_scanner_handler_dispatches_modes(monkeypatch):
    s = MemoryStore(); cfg.save(s, {"external_rate": 7})
    calls = []
    monkeypatch.setattr(jobs.scan, "run_daily", lambda *a, **k: calls.append(("daily", a, k)) or {"d": 1})
    monkeypatch.setattr(jobs.scan, "run_matches", lambda *a, **k: calls.append(("matches", a, k)) or {"m": 1})
    runners = []
    d = {"store": s, "clients": "C", "bedrock": "B", "lam": Lam(), "index": TemplateIndex(), "sns": None,
         "runner_factory": lambda rate: runners.append(rate) or "R"}
    assert jobs.scanner_handler({"source": "aws.events"}, deps=d) == {"d": 1}  # a scheduled event has no mode: daily
    assert jobs.scanner_handler({"mode": "daily"}, deps=d) == {"d": 1}
    assert jobs.scanner_handler({"mode": "matches", "pairs": [{"asset_id": "a"}]}, deps=d) == {"m": 1}
    assert runners == [7, 7, 7] and [c[0] for c in calls] == ["daily", "daily", "matches"]
    with pytest.raises(ValueError):
        jobs.scanner_handler({"mode": "nope"}, deps=d)


def test_scanner_handler_recheck_mode(monkeypatch):
    s = MemoryStore(); ok, _ = seed(s); item, key = finding(s, ok, "x")
    monkeypatch.setattr(jobs.scan, "recheck_external", lambda store, runner, it, now, **k: it["id"] == item["id"] or None)
    d = {"store": s, "clients": "C", "bedrock": "B", "lam": Lam(), "index": TemplateIndex(), "sns": None, "runner_factory": lambda rate: "R"}
    assert jobs.scanner_handler({"mode": "recheck", "finding_key": key}, deps=d) == {"result": True}
    with pytest.raises(ValueError):
        jobs.scanner_handler({"mode": "recheck", "finding_key": "0" * 24}, deps=d)
