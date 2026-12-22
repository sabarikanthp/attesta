"""Regression tests for the whole-branch review of the outside view."""
from attesta.exposure import feeds, runner as rn
from attesta.exposure.matching import version_state
from attesta.exposure.models import Affected, Asset, Cve
from attesta.exposure.templates import parse_template, safe_template
from attesta.exposure.versions import is_affected
from attesta.store import MemoryStore

NOW = 4_000_000_000


def aff(start=None, end=None, si=True, ei=False):
    return Affected("openssl", None, start, si, end, ei)


def test_letter_suffix_versions_are_not_called_safe():
    assert is_affected("1.0.2k", aff(end="1.0.2u")) is None


def test_prerelease_at_an_exclusive_boundary_is_unknown():
    assert is_affected("2.4.0-rc1", aff(end="2.4.0")) is None


def test_clear_cut_comparison_still_decides():
    assert is_affected("1.0.1", aff(end="1.0.2")) is True
    assert is_affected("1.0.3", aff(end="1.0.2")) is False


def test_missing_product_in_fingerprint_is_unknown_not_safe():
    cve = Cve("CVE-2024-1", "", False, None, 9.0, (Affected("nginx", None, None, True, "1.25.0", False),), 0)
    a = Asset("a", "alb", "h.example.com", None, None, True, fingerprint={"software": [], "ports": [443]})
    assert version_state(cve, a, "nginx") == (None, None)


def test_exact_version_cpe_matches_only_that_version():
    doc = {"vulnerabilities": [{"cve": {"id": "CVE-2024-2", "descriptions": [], "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*"}]}]}]}}]}
    (c,) = feeds.parse_nvd(doc)
    assert is_affected("1.25.3", c.affected[0]) is True
    assert is_affected("1.24.0", c.affected[0]) is False


def test_nvd_cursor_stays_put_when_results_were_truncated():
    pages = []

    def http(url, headers):
        if "nvd" in url:
            pages.append(url)
            return {"vulnerabilities": [], "totalResults": 99999}
        if "known_exploited" in url:
            return {"vulnerabilities": []}
        return {"data": []}
    s = MemoryStore()
    s.put("FEED", "nvd", {"cursor": NOW - 3600})
    feeds.sync_feeds(s, http, NOW)
    assert s.get("FEED", "nvd")["cursor"] < NOW


def test_epss_asks_for_new_nvd_ids_even_when_kev_is_large():
    asked = []

    def http(url, headers):
        if "nvd" in url:
            return {"vulnerabilities": [{"cve": {"id": "CVE-2099-0001", "descriptions": []}}], "totalResults": 1}
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": f"CVE-2010-{i:04d}", "shortDescription": "x"} for i in range(1, 600)]}
        asked.append(url)
        return {"data": []}
    feeds.sync_feeds(MemoryStore(), http, NOW)
    assert any("CVE-2099-0001" in u for u in asked)


def test_epss_ignores_ids_that_are_not_cve_ids():
    asked = []

    def http(url, headers):
        if "nvd" in url:
            return {"vulnerabilities": [], "totalResults": 0}
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2024-1&x=1", "shortDescription": "x"}]}
        asked.append(url)
        return {"data": []}
    feeds.sync_feeds(MemoryStore(), http, NOW)
    assert not any("&x=1" in u for u in asked)


def tmpl(extra, tags="cve"):
    return parse_template(f"id: cve-2024-9\ninfo:\n  name: t\n  severity: high\n  tags: {tags}\nhttp:\n  - method: GET\n    path:\n      - '{{{{BaseURL}}}}/x'\n{extra}")


def test_block_style_tag_list_is_read():
    t = parse_template("id: cve-2024-9\ninfo:\n  severity: high\n  tags:\n    - cve\n    - intrusive\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n")
    assert not safe_template(t)


def test_post_with_body_is_rejected():
    t = parse_template("id: cve-2024-9\ninfo:\n  severity: high\n  tags: cve\nhttp:\n  - method: POST\n    path:\n      - '{{BaseURL}}/upload'\n    body: 'x'\n")
    assert not safe_template(t)


def test_raw_post_is_rejected():
    t = parse_template("id: cve-2024-9\ninfo:\n  severity: high\n  tags: cve\nhttp:\n  - raw:\n      - |\n        POST /upload HTTP/1.1\n        Host: {{Hostname}}\n")
    assert not safe_template(t)


def test_plain_get_template_is_still_allowed():
    assert safe_template(tmpl(""))


def test_upload_and_injection_tags_are_blocked():
    for tag in ("fileupload", "sqli", "injection", "default-login", "oast"):
        assert not safe_template(tmpl("", tags=f"cve,{tag}")), tag


def test_nuclei_does_not_follow_redirects_or_reach_local_networks():
    cmd = rn.build_nuclei_cmd("a.example.com", ["cve-2024-1"], 5, "/opt/t")
    assert "-dr" in cmd and "-lna" in cmd


# ---- scan: never close a finding on missing data -------------------------------------------------
import re
from pathlib import Path

import pytest

from attesta import jobs, service
from attesta.exposure import findings as fx
from attesta.exposure.recon import discover_assets
from attesta.exposure.scan import recheck_external, run_daily, run_matches
from attesta.exposure.templates import TemplateIndex
from attesta.validate_ids import safe_id
from helpers import FakeBedrock
from test_exposure_recon import Fake, clients, full
from test_exposure_scan import INDEX, FakeRunner, PUBLIC, ext, hit, settings, sg_clients, verdict

NOW2 = 1_000_000


def cdn_with_finding(s, key="demo-admin-panel"):
    cdn = next(x for x in discover_assets(full(), NOW2) if x.host == "cdn.example.com")
    s.put("ASSET", cdn.id, cdn.to_dict())
    return cdn, fx.upsert(s, asset=cdn, key=key, title="t", severity="HIGH", confidence="confirmed", description="", why="",
                          cve=None, evidence={"template_id": key}, now=1)


def status(s, f):
    return s.get("FINDING", safe_id(f["id"]))["status"]


DEAD = {"software": [], "ports": [], "tls": {"protocol": None, "expires": None}}


def test_host_that_answers_on_no_port_is_not_read_as_clean():
    s = settings(MemoryStore())
    _, f = cdn_with_finding(s)
    out = run_daily(s, full(), FakeRunner(fingerprints={"cdn.example.com": DEAD}), INDEX, FakeBedrock(), NOW2, resolve=PUBLIC)
    assert status(s, f) == "open" and any(x["host"] == "cdn.example.com" for x in out["skipped"])


def test_recheck_of_unreachable_host_is_unknown():
    s = settings(MemoryStore())
    _, f = cdn_with_finding(s)
    item = s.get("FINDING", safe_id(f["id"]))
    assert recheck_external(s, FakeRunner(fingerprints={"cdn.example.com": DEAD}), item, NOW2, resolve=PUBLIC) is None
    assert recheck_external(s, FakeRunner(), item, NOW2, resolve=PUBLIC) is True


def test_failed_discovery_listing_does_not_mark_assets_gone():
    s = settings(MemoryStore())
    cdn, f = cdn_with_finding(s)
    broken = lambda name: Fake(list_distributions=RuntimeError("Throttling")) if name == "cloudfront" else full()(name)  # noqa: E731
    run_daily(s, broken, FakeRunner(), INDEX, FakeBedrock(), NOW2, resolve=PUBLIC)
    assert not s.get("ASSET", cdn.id).get("gone") and status(s, f) == "open"


def test_failed_security_group_lookup_keeps_open_port_findings():
    s = settings(MemoryStore())
    run_daily(s, sg_clients(), FakeRunner(), TemplateIndex(), FakeBedrock(), NOW2, resolve=PUBLIC)
    before = {f["id"] for f in ext(s) if f.get("security_control")}
    assert before
    base = sg_clients()
    flaky = lambda name: Fake(describe_network_interfaces=base("ec2").describe_network_interfaces(), describe_security_groups=RuntimeError("x"),  # noqa: E731
                              describe_addresses={"Addresses": []}) if name == "ec2" else base(name)
    run_daily(s, flaky, FakeRunner(), TemplateIndex(), FakeBedrock(), NOW2 + 10, resolve=PUBLIC)
    assert {f["id"] for f in ext(s) if f.get("security_control") and f["status"] != "resolved"} == before


def test_empty_template_index_does_not_resolve_exposure_findings():
    s = settings(MemoryStore())
    _, f = cdn_with_finding(s)
    run_daily(s, full(), FakeRunner(), TemplateIndex(), FakeBedrock(), NOW2, resolve=PUBLIC)
    assert status(s, f) == "open"


def test_a_dismissing_validator_cannot_close_an_existing_finding():
    s = settings(MemoryStore())
    _, f = cdn_with_finding(s)
    run_daily(s, full(), FakeRunner(hits={"cdn.example.com": [hit()]}), INDEX, FakeBedrock(verdict("dismissed")), NOW2, resolve=PUBLIC)
    assert status(s, f) == "open"


def test_daily_scan_stops_at_its_deadline_but_still_finishes_up():
    s = settings(MemoryStore(), max_assets_per_run=10)
    t = iter(range(0, 10_000, 500))
    out = run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), NOW2, resolve=PUBLIC, max_seconds=900, clock=lambda: next(t))
    assert 0 < out["scanned"] < out["assets"]
    assert s.query("XSCAN")  # the closing steps still ran


def test_stale_asset_is_not_probed_outside_the_daily_run():
    s = settings(MemoryStore())
    cdn = next(x for x in discover_assets(full(), 1) if x.host == "cdn.example.com")
    s.put("ASSET", cdn.id, {**cdn.to_dict(), "last_seen": NOW2 - 3 * 86400})
    s.put("CVE", "CVE-2099-0001", Cve("CVE-2099-0001", "", True, None, 9.0, (), 0).to_dict())
    r = FakeRunner()
    out = run_matches(s, [{"asset_id": cdn.id, "cve": "CVE-2099-0001", "templates": ["CVE-2099-0001"]}], r, FakeBedrock(), NOW2, resolve=PUBLIC)
    assert r.checked == [] and out["skipped"]
    assert recheck_external(s, r, {"asset_id": cdn.id, "evidence": {"template_id": "x"}}, NOW2, resolve=PUBLIC) is None


def test_match_ids_must_be_in_the_local_template_index():
    s = settings(MemoryStore())
    cdn = next(x for x in discover_assets(full(), NOW2) if x.host == "cdn.example.com")
    s.put("ASSET", cdn.id, cdn.to_dict())
    s.put("CVE", "CVE-2099-0001", Cve("CVE-2099-0001", "", True, None, 9.0, (), 0).to_dict())
    r = FakeRunner()
    run_matches(s, [{"asset_id": cdn.id, "cve": "CVE-2099-0001", "templates": ["not-in-index"]}], r, FakeBedrock(), NOW2, resolve=PUBLIC,
                allowed={"CVE-2099-0001"})
    assert r.checked == []


def test_deferred_match_pairs_are_requeued():
    sent = []
    s = settings(MemoryStore())
    store_pairs = [{"asset_id": "a", "cve": "CVE-2099-0001", "templates": []}] * 3
    t = iter([0, 10_000, 10_000, 10_000, 10_000])
    d = {"store": s, "runner_factory": lambda rate: FakeRunner(), "bedrock": FakeBedrock(), "lam": object(),
         "requeue": lambda pairs: sent.append(pairs), "clock": lambda: next(t)}
    jobs.scanner_handler({"mode": "matches", "pairs": store_pairs}, deps=d)
    assert sent and len(sent[0]) == 3


# ---- accepted risk -------------------------------------------------------------------------------
def test_accept_is_refused_for_compliance_findings():
    s = MemoryStore()
    s.put("FINDING", "sh1", {"id": "sh1", "source": "securityhub", "status": "open", "title": "t", "severity": "HIGH", "resource_arn": "r", "resource_type": "AwsS3Bucket",
                             "events": []})
    with pytest.raises(ValueError):
        service.resolve(s, None, "sh1", "accept", reason="because", days=7)


def test_acceptance_expires_even_when_the_outside_view_is_off():
    s = MemoryStore()
    s.put("FINDING", safe_id("x1"), {"id": "x1", "source": "external", "status": "accepted", "accepted": {"reason": "r", "until": 5}, "events": []})
    d = {"store": s, "lam": None, "bedrock": object(), "sns": None, "http": object()}
    jobs.feeds_handler({}, deps=d)
    assert s.get("FINDING", safe_id("x1"))["status"] == "open"


# ---- scope ---------------------------------------------------------------------------------------
def test_name_with_one_record_set_outside_the_account_is_not_in_scope():
    from test_exposure_recon import ALB
    r53 = Fake(list_hosted_zones={"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com.", "Config": {"PrivateZone": False}}]},
               list_resource_record_sets={"ResourceRecordSets": [
                   {"Name": "split.example.com.", "Type": "A", "SetIdentifier": "a", "AliasTarget": {"DNSName": ALB + "."}},
                   {"Name": "split.example.com.", "Type": "A", "SetIdentifier": "b", "ResourceRecords": [{"Value": "1.1.1.1"}]}]})
    base = full()
    c = lambda name: r53 if name == "route53" else base(name)  # noqa: E731
    (a,) = [x for x in discover_assets(c, 1) if x.host == "split.example.com"]
    assert a.in_scope is False


def test_open_port_findings_for_icmp_and_per_protocol_rules_are_distinct():
    from attesta.exposure.scan import _world_open
    sg = {"IpPermissions": [{"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
    assert (-1, -1) not in _world_open(sg)
