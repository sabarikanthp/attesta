import json
from pathlib import Path

from attesta.exposure import feeds
from attesta.exposure.models import Cve
from attesta.store import MemoryStore

FIX = Path(__file__).parent / "fixtures" / "feeds"
NOW = 4_000_000_000


def doc(name):
    return json.loads((FIX / name).read_text("utf-8"))


def fake_http(**docs):
    calls = []

    def http(url, headers):
        calls.append((url, headers))
        for key, v in docs.items():
            if key in url:
                if isinstance(v, Exception):
                    raise v
                return v
        raise AssertionError("unexpected url " + url)
    http.calls = calls
    return http


def test_parse_kev_fixture():
    k = feeds.parse_kev(doc("kev.json"))
    assert set(k) == {"CVE-2099-0001", "CVE-2099-0003"} and k["CVE-2099-0001"]["product"] == "nginx"


def test_parse_nvd_fixture_extracts_ranges_and_score():
    cves = {c.id: c for c in feeds.parse_nvd(doc("nvd.json"))}
    c = cves["CVE-2099-0001"]
    assert c.cvss == 9.8 and "Demo nginx flaw" in c.summary and len(c.affected) == 1
    a = c.affected[0]
    assert (a.product, a.vendor, a.start, a.start_incl, a.end, a.end_incl) == ("nginx", "f5", "1.20.0", True, "1.24.1", False)
    assert cves["CVE-2099-0004"].cvss == 5.5


def test_nvd_cve_without_configurations_has_no_affected():
    c = {c.id: c for c in feeds.parse_nvd(doc("nvd.json"))}["CVE-2099-0002"]
    assert c.affected == () and c.cvss is None


def test_parse_skips_bad_records_without_raising():
    assert feeds.parse_nvd({"vulnerabilities": [None, 5, {"cve": "x"}, {"cve": {}}]}) == []
    assert feeds.parse_kev({"vulnerabilities": [None, {"cveID": 7}]}) == {}
    assert feeds.parse_epss({"data": [None, {"cve": "CVE-1", "epss": "oops"}]}) == {}
    assert feeds.parse_nvd("garbage") == [] and feeds.parse_kev([]) == {} and feeds.parse_epss(None) == {}


def test_epss_parse():
    assert feeds.parse_epss(doc("epss.json")) == {"CVE-2099-0001": 0.91, "CVE-2099-0002": 0.001}


def good_http():
    return fake_http(known_exploited=doc("kev.json"), nvd=doc("nvd.json"), first=doc("epss.json"))


def test_sync_merges_kev_epss_into_cve():
    store = MemoryStore()
    res = feeds.sync_feeds(store, good_http(), NOW)
    c = Cve.from_dict(store.get("CVE", "CVE-2099-0001"))
    assert c.kev is True and c.epss == 0.91 and c.cvss == 9.8
    assert set(res.status.values()) == {"ok"}
    assert "CVE-2099-0001" in res.new_cve_ids and "CVE-2099-0003" in res.new_cve_ids  # KEV-only entry stored too
    assert Cve.from_dict(store.get("CVE", "CVE-2099-0003")).kev is True
    assert store.get("FEED", "nvd")["count"] == 3


def test_sync_second_run_reports_nothing_new():
    store = MemoryStore()
    feeds.sync_feeds(store, good_http(), NOW)
    assert feeds.sync_feeds(store, good_http(), NOW + 3600).new_cve_ids == []


def test_sync_survives_bad_feed():
    store = MemoryStore()
    http = fake_http(known_exploited={}, nvd=RuntimeError("boom"), first={"data": [{"cve": "CVE-2099-0001", "epss": "0."}]})
    res = feeds.sync_feeds(store, http, NOW)
    assert res.status["nvd"].startswith("error") and res.status["kev"].startswith("error")
    assert store.get("FEED", "nvd")["last_error"]
    assert "last_success" not in store.get("FEED", "nvd") or store.get("FEED", "nvd")["last_success"] == 0
    assert res.status["epss"] == "ok"


def test_nvd_window_never_exceeds_120_days_and_follows_cursor():
    store = MemoryStore()
    store.put("FEED", "nvd", {"cursor": NOW - 300 * 86400, "last_success": 1, "count": 0})
    http = good_http()
    feeds.sync_feeds(store, http, NOW)
    nvd_url = next(u for u, _ in http.calls if "nvd" in u)
    import re
    from datetime import datetime
    s, e = (datetime.fromisoformat(x) for x in re.findall(r"lastMod(?:Start|End)Date=([^&]+)", nvd_url))
    assert (e - s).days <= 120
    assert store.get("FEED", "nvd")["cursor"] == NOW


def test_api_key_sent_in_header_only_when_given():
    http = good_http()
    feeds.sync_feeds(MemoryStore(), http, NOW, api_key="k")
    assert any(h.get("apiKey") == "k" for u, h in http.calls if "nvd" in u)
    http2 = good_http()
    feeds.sync_feeds(MemoryStore(), http2, NOW)
    assert all("apiKey" not in h for _, h in http2.calls)


def test_templates_attach_to_stored_cve():
    store = MemoryStore()
    feeds.sync_feeds(store, good_http(), NOW, templates={"CVE-2099-0001": ["t-1"]})
    assert Cve.from_dict(store.get("CVE", "CVE-2099-0001")).template_ids == ("t-1",)
