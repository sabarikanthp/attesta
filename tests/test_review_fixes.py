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
