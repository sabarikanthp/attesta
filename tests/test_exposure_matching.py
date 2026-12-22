import json
from pathlib import Path

from attesta.exposure import findings as fx
from attesta.exposure.matching import match_recent, run_feeds
from attesta.exposure.models import Asset
from attesta.store import MemoryStore
from attesta.validate_ids import safe_id
from helpers import FakeBedrock

FIX = Path(__file__).parent / "fixtures" / "feeds"
NOW = 4_000_000_000


def doc(n):
    return json.loads((FIX / n).read_text("utf-8"))


def http_for(nvd=None, kev=None):
    docs = {"known_exploited": kev or doc("kev.json"), "nvd": nvd or doc("nvd.json"), "first": doc("epss.json")}

    def http(url, headers):
        for k, v in docs.items():
            if k in url:
                return v
        raise AssertionError(url)
    return http


def failing_http(url, headers):
    raise RuntimeError("network down")


def setup(software=(("nginx", "1.24.0"),), external=True, **settings):
    s = MemoryStore()
    s.put("SETTINGS", "current", {"external_scan": external, **settings})
    fp = {"software": [{"product": p, "version": v} for p, v in software], "ports": [443], "tls": {"protocol": None, "expires": None}}
    a = Asset("a1", "alb", "web.example.com", None, "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc", True, "", fp, 1, 1)
    s.put("ASSET", "a1", a.to_dict())
    return s


class Recorder:
    def __init__(self):
        self.pairs, self.mail = [], []

    def scanner(self, pairs):
        self.pairs += pairs

    def notify(self, subject, message):
        self.mail.append((subject, message))


MATCH = {"matches": [{"asset_id": "a1", "product": "nginx", "reason": "nginx 1.24.0 is in the affected range"}]}


def run(store, bedrock, rec, http=None, **kw):
    return run_feeds(store, http or http_for(), rec.scanner, rec.notify, NOW, bedrock, force=True, **kw)


def all_findings(s):
    return [i for i in s.query("FINDING") if i.get("source") == "external"]


def test_skipped_when_disabled():
    s, rec = setup(external=False), Recorder()
    assert run_feeds(s, http_for(), rec.scanner, rec.notify, NOW, FakeBedrock()) == {"skipped": True, "reason": "external scan is off"}
    assert s.query("CVE") == []


def test_skipped_inside_interval_unless_forced():
    s, rec = setup(), Recorder()
    b = FakeBedrock(MATCH)
    assert "skipped" not in run_feeds(s, http_for(), rec.scanner, rec.notify, NOW, b)
    assert run_feeds(s, http_for(), rec.scanner, rec.notify, NOW + 600, FakeBedrock())["skipped"] is True


def test_no_asset_match_sends_no_traffic_and_no_model_call():
    s, rec, b = setup(software=(("apache", "2.4.58"),)), Recorder(), FakeBedrock()
    out = run(s, b, rec)
    assert rec.pairs == [] and all_findings(s) == [] and b.calls == [] and out["matches"] == 0 and out["new_cves"] >= 2


def test_version_outside_range_is_not_advised():
    s, rec, b = setup(software=(("nginx", "1.25.0"),)), Recorder(), FakeBedrock()
    run(s, b, rec)
    assert b.calls == [] and rec.pairs == []


def test_match_with_template_is_queued():
    s, rec = setup(), Recorder()
    s.put("TEMPLATES", "index", {"cve": {"CVE-2099-0001": ["CVE-2099-0001"]}})
    out = run(s, FakeBedrock(MATCH), rec)
    assert rec.pairs == [{"asset_id": "a1", "cve": "CVE-2099-0001", "templates": ["CVE-2099-0001"]}]
    assert out["queued"] == 1 and all_findings(s) == []


def test_match_without_template_creates_possible_finding():
    s, rec = setup(), Recorder()
    out = run(s, FakeBedrock(MATCH), rec)
    f = all_findings(s)
    assert rec.pairs == [] and out["matches"] == 1 and len(f) == 1
    assert f[0]["confidence"] == "possible" and f[0]["cve"] == "CVE-2099-0001" and f[0]["severity"] == "CRITICAL"
    assert "affected range" in f[0]["why"] and f[0]["id"] == fx.external_id("a1", "CVE-2099-0001")


def test_unknown_version_is_possible_with_reason():
    s, rec = setup(software=(("nginx", None),)), Recorder()
    run(s, FakeBedrock(MATCH), rec)
    (f,) = all_findings(s)
    assert f["confidence"] == "possible" and "version not visible" in f["why"]


def test_kev_match_notifies_when_enabled_and_not_when_disabled():
    s, rec = setup(), Recorder()
    run(s, FakeBedrock(MATCH), rec)
    assert len(rec.mail) == 1 and "CVE-2099-0001" in rec.mail[0][1] and "web.example.com" in rec.mail[0][1]
    s2, rec2 = setup(kev_email=False), Recorder()
    run(s2, FakeBedrock(MATCH), rec2)
    assert rec2.mail == []


def test_low_epss_low_cvss_not_advised():
    nvd = {"vulnerabilities": [d for d in doc("nvd.json")["vulnerabilities"] if d["cve"]["id"] == "CVE-2099-0004"], "totalResults": 1}
    s, rec, b = setup(), Recorder(), FakeBedrock()
    out = run(s, b, rec, http=http_for(nvd, kev={"vulnerabilities": []}))
    assert b.calls == [] and out["candidates"] == 0 and out["new_cves"] == 1


def test_budget_exhaustion_is_not_fatal():
    s, rec = setup(feed_token_budget=1), Recorder()
    out = run(s, FakeBedrock(MATCH), rec)
    assert "budget" in out["note"] and all_findings(s) == []


def test_cve_without_cpe_data_goes_by_summary_and_does_not_crash():
    s, rec = setup(software=(("widgetserver", "3.1"),)), Recorder()
    reply = {"matches": [{"asset_id": "a1", "product": "widgetserver", "reason": "summary names WidgetServer"}]}
    run(s, FakeBedrock(reply), rec)
    (f,) = all_findings(s)
    assert f["cve"] == "CVE-2099-0003" and f["confidence"] == "possible" and f["severity"] in ("HIGH", "CRITICAL")


def test_all_feeds_failing_is_not_fatal():
    s, rec = setup(), Recorder()
    out = run(s, FakeBedrock(), rec, http=failing_http)
    assert out["matches"] == 0 and out["feeds"]["kev"].startswith("error") and out["feeds"]["nvd"].startswith("error")


def test_unverified_assets_are_never_matched():
    s, rec = setup(), Recorder()
    a = Asset.from_dict(s.get("ASSET", "a1"))
    s.put("ASSET", "a1", {**a.to_dict(), "in_scope": False, "reason": "points outside this account"})
    b = FakeBedrock()
    run(s, b, rec)
    assert b.calls == [] and all_findings(s) == []
    s.put("SETTINGS", "current", {"external_scan": True, "confirmed_assets": ["web.example.com"]})
    match_recent(s, FakeBedrock(MATCH), rec.scanner, rec.notify, NOW)  # a later daily scan re-checks stored CVEs
    assert len(all_findings(s)) == 1


def test_match_recent_does_not_repay_the_model_for_the_same_pair():
    s, rec = setup(), Recorder()
    run(s, FakeBedrock(MATCH), rec)
    b = FakeBedrock()
    match_recent(s, b, rec.scanner, rec.notify, NOW + 86400)
    assert b.calls == []
    a = Asset.from_dict(s.get("ASSET", "a1"))  # a new version on the asset makes the pair worth asking about again
    s.put("ASSET", "a1", {**a.to_dict(), "fingerprint": {**a.fingerprint, "software": [{"product": "nginx", "version": "1.23.0"}]}})
    b2 = FakeBedrock(MATCH)
    match_recent(s, b2, rec.scanner, rec.notify, NOW + 2 * 86400)
    assert len(b2.calls) == 1
