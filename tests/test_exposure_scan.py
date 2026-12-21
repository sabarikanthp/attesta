from attesta.exposure import findings as fx
from attesta.exposure.models import Asset, Cve, Hit
from attesta.exposure.recon import discover_assets
from attesta.exposure.scan import recheck_external, run_daily, run_matches
from attesta.exposure.templates import TemplateIndex
from attesta.store import MemoryStore
from attesta.validate_ids import safe_id
from helpers import FakeBedrock
from test_exposure_recon import Fake, clients, full

NOW = 1_000_000
PUBLIC = lambda host: ["8.8.8.8"]  # noqa: E731


class FakeRunner:
    def __init__(self, fingerprints=None, hits=None, failed=False):
        self.fp, self.hits, self.failed, self.fingerprinted, self.checked = fingerprints or {}, hits or {}, failed, [], []

    def fingerprint(self, host):
        self.fingerprinted.append(host)
        return self.fp.get(host, {"software": [{"product": "nginx", "version": "1.24.0"}], "ports": [443], "tls": {"protocol": None, "expires": None}})

    def check(self, host, ids):
        self.checked.append((host, list(ids)))
        return list(self.hits.get(host, []))


def settings(store, **kw):
    store.put("SETTINGS", "current", {"external_scan": True, **kw})
    return store


def ext(store):
    return [i for i in store.query("FINDING") if i.get("source") == "external"]


def hit(tid="demo-admin-panel", sev="medium"):
    return Hit(tid, "Demo admin panel exposed", sev, "https://cdn.example.com/admin", "GET /admin", "<title>Admin</title>")


INDEX = TemplateIndex(cve={"CVE-2099-0001": ["CVE-2099-0001"]}, exposure=["demo-admin-panel"])


def verdict(v, reason="r"):
    return {"verdict": v, "reason": reason}


def test_skipped_when_disabled():
    s = MemoryStore()
    assert run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), NOW)["skipped"] is True


def test_unverified_asset_never_probed():
    s, r = settings(MemoryStore()), FakeRunner()
    resolver = lambda h: ["169.254.169.254"] if h == "www.example.com" else ["8.8.8.8"]  # noqa: E731
    out = run_daily(s, full(), r, INDEX, FakeBedrock(), NOW, resolve=resolver)
    probed = set(r.fingerprinted) | {h for h, _ in r.checked}
    assert "docs.example.com" not in probed and "other.example.com" not in probed and "www.example.com" not in probed
    reasons = {x["host"]: x["reason"] for x in out["skipped"]}
    assert "outside this account" in reasons["docs.example.com"] and "non-public" in reasons["www.example.com"]


def test_confirmed_third_party_name_is_probed_when_public():
    s, r = settings(MemoryStore(), confirmed_assets=["docs.example.com"]), FakeRunner()
    run_daily(s, full(), r, INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert "docs.example.com" in r.fingerprinted


def test_asset_cap_and_oldest_first():
    s = settings(MemoryStore(), max_assets_per_run=2)
    for a in discover_assets(full(), 1):
        last = {"cdn.example.com": 1, "d111.cloudfront.net": 2}.get(a.host, 100)
        s.put("ASSET", a.id, {**a.to_dict(), "last_scanned": last})
    r = FakeRunner()
    out = run_daily(s, full(), r, INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert r.fingerprinted == ["cdn.example.com", "d111.cloudfront.net"] and out["scanned"] == 2
    assert Asset.from_dict(s.get("ASSET", discover_assets(full(), 1)[0].id)).last_seen == NOW


def test_confirmed_exposure_hit_creates_finding_with_evidence():
    s = settings(MemoryStore(), max_assets_per_run=1)
    run_daily(s, full(), FakeRunner(hits={"d111.cloudfront.net": [hit()], "cdn.example.com": [hit()]}), INDEX,
              FakeBedrock(verdict("confirmed", "panel title visible")), NOW, resolve=PUBLIC)
    (f,) = ext(s)
    assert f["confidence"] == "confirmed" and f["severity"] == "MEDIUM" and f["evidence"]["matched_at"].endswith("/admin")
    assert f["evidence"]["validator"] == "panel title visible" and f["id"].endswith("/demo-admin-panel")


def test_dismissed_hit_creates_no_finding_and_inconclusive_becomes_possible():
    s = settings(MemoryStore(), max_assets_per_run=1)
    run_daily(s, full(), FakeRunner(hits={"cdn.example.com": [hit()], "d111.cloudfront.net": [hit()]}), INDEX,
              FakeBedrock(verdict("dismissed")), NOW, resolve=PUBLIC)
    assert ext(s) == []
    s2 = settings(MemoryStore(), max_assets_per_run=1)
    run_daily(s2, full(), FakeRunner(hits={"cdn.example.com": [hit()], "d111.cloudfront.net": [hit()]}), INDEX,
              FakeBedrock(verdict("inconclusive")), NOW, resolve=PUBLIC)
    assert [f["confidence"] for f in ext(s2)] == ["possible"]


def sg_clients():
    base = full()
    ec2 = Fake(describe_addresses={"Addresses": []},
               describe_network_interfaces={"NetworkInterfaces": [{"NetworkInterfaceId": "eni-1", "Association": {"PublicIp": "9.9.9.9"}, "Groups": [{"GroupId": "sg-1"}]}]},
               describe_security_groups={"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
                   {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
                   {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []},
                   {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": []},
                   {"IpProtocol": "-1", "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]})
    return lambda name: ec2 if name == "ec2" else (clients(route53=Fake(), elbv2=Fake(), cloudfront=Fake(), apigatewayv2=Fake(), s3=Fake(), rds=Fake())(name))


def test_open_sg_port_finding_carries_target_ports():
    s = settings(MemoryStore())
    run_daily(s, sg_clients(), FakeRunner(), TemplateIndex(), FakeBedrock(), NOW, resolve=PUBLIC)
    by = {tuple(f["target_ports"]): f for f in ext(s)}
    assert set(by) == {(22, 22), (-1, -1)}  # 443 is expected to be open, 5432 is not world-open
    f = by[(22, 22)]
    assert f["security_control"] == "ATTESTA.EXT.OPEN_PORT" and f["resource_arn"] == "arn:aws:ec2:::security-group/sg-1"
    assert f["severity"] == "HIGH" and f["confidence"] == "confirmed" and by[(-1, -1)]["severity"] == "CRITICAL"


def test_unscanned_asset_findings_are_not_resolved():
    s = settings(MemoryStore(), max_assets_per_run=1)
    other = Asset("zz", "alb", "kept.example.com", None, None, True, "", None, NOW, 0)
    s.put("ASSET", "zz", other.to_dict())
    kept = fx.upsert(s, asset=other, key="demo-admin-panel", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                     cve=None, evidence={}, now=1)
    # kept.example.com is not discoverable now, so it is gone and resolves; a still-existing but unscanned asset must not
    a2 = discover_assets(full(), 1)[0]
    s.put("ASSET", a2.id, a2.to_dict())
    other2 = fx.upsert(s, asset=a2, key="demo-admin-panel", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                       cve=None, evidence={}, now=1)
    # make a2 the least recently scanned so the cap picks something else
    s.put("ASSET", a2.id, {**a2.to_dict(), "last_scanned": NOW})
    run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert s.get("FINDING", safe_id(kept["id"]))["status"] == "resolved"  # asset vanished
    assert s.get("FINDING", safe_id(other2["id"]))["status"] == "open"   # asset exists, was not scanned this run


def test_tool_failure_does_not_resolve_findings():
    s = settings(MemoryStore())
    a = discover_assets(full(), 1)
    cdn = next(x for x in a if x.host == "cdn.example.com")
    s.put("ASSET", cdn.id, cdn.to_dict())
    f = fx.upsert(s, asset=cdn, key="demo-admin-panel", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                  cve=None, evidence={}, now=1)
    out = run_daily(s, full(), FakeRunner(failed=True), INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert s.get("FINDING", safe_id(f["id"]))["status"] == "open" and out["scanned"] == 0


def test_vanished_asset_is_marked_gone():
    s = settings(MemoryStore())
    s.put("ASSET", "old", Asset("old", "alb", "old.example.com", None, None, True, "", None, 1, 1).to_dict())
    run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert s.get("ASSET", "old")["gone"] is True


def test_daily_persists_template_index_and_expires_acceptance():
    s = settings(MemoryStore())
    a = Asset("zz", "alb", "x.example.com", None, None, True, "", None, NOW, 0)
    s.put("ASSET", "zz", a.to_dict())
    item = fx.upsert(s, asset=a, key="k", title="t", severity="LOW", confidence="possible", description="", why="", cve=None, evidence={}, now=1)
    s.put("FINDING", safe_id(item["id"]), fx.accept(item, "ok", 1, 1))
    run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), 1 + 86400 + 5, resolve=PUBLIC)
    assert s.get("TEMPLATES", "index")["cve"] == INDEX.cve
    assert s.get("FINDING", safe_id(item["id"]))["status"] in ("open", "resolved")  # reopened by expiry, then reconciled as gone


# ---- run_matches ----

def cve_item(s, tid=("CVE-2099-0001",)):
    c = Cve("CVE-2099-0001", "Demo nginx flaw", True, 0.9, 9.8, (), 1, tuple(tid))
    s.put("CVE", c.id, c.to_dict())
    return c


def asset_item(s, host="web.example.com", **kw):
    fp = {"software": [{"product": "nginx", "version": "1.24.0"}], "ports": [443], "tls": {"protocol": None, "expires": None}}
    a = Asset("a1", "alb", host, None, "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc", True, "", fp, 1, 1)
    s.put("ASSET", "a1", {**a.to_dict(), **kw})
    return a


PAIR = {"asset_id": "a1", "cve": "CVE-2099-0001", "templates": ["CVE-2099-0001"]}


def cve_hit():
    return Hit("CVE-2099-0001", "Demo nginx flaw", "high", "https://web.example.com/demo", "GET /demo", "demo-vulnerable")


def test_match_confirmed_creates_confirmed_finding():
    s = settings(MemoryStore()); cve_item(s); asset_item(s)
    r = FakeRunner(hits={"web.example.com": [cve_hit()]})
    out = run_matches(s, [PAIR], r, FakeBedrock({"templates": ["CVE-2099-0001"]}, verdict("confirmed")), NOW, resolve=PUBLIC)
    (f,) = ext(s)
    assert r.checked == [("web.example.com", ["CVE-2099-0001"])] and f["confidence"] == "confirmed" and f["cve"] == "CVE-2099-0001"
    assert f["severity"] == "HIGH" and out["findings"] == 1 and f["evidence"]["kev"] is True


def test_match_inconclusive_possible_dismissed_nothing_and_no_hit_nothing():
    s = settings(MemoryStore()); cve_item(s); asset_item(s)
    run_matches(s, [PAIR], FakeRunner(hits={"web.example.com": [cve_hit()]}), FakeBedrock({"templates": ["CVE-2099-0001"]}, verdict("inconclusive")), NOW, resolve=PUBLIC)
    assert [f["confidence"] for f in ext(s)] == ["possible"]
    s2 = settings(MemoryStore()); cve_item(s2); asset_item(s2)
    run_matches(s2, [PAIR], FakeRunner(hits={"web.example.com": [cve_hit()]}), FakeBedrock({"templates": ["CVE-2099-0001"]}, verdict("dismissed")), NOW, resolve=PUBLIC)
    run_matches(s2, [PAIR], FakeRunner(), FakeBedrock({"templates": ["CVE-2099-0001"]}), NOW, resolve=PUBLIC)
    assert ext(s2) == []


def test_match_skips_unprobeable_asset():
    s = settings(MemoryStore()); cve_item(s); asset_item(s)
    r = FakeRunner(hits={"web.example.com": [cve_hit()]})
    out = run_matches(s, [PAIR], r, FakeBedrock(), NOW, resolve=lambda h: ["10.0.0.1"])
    assert r.checked == [] and out["skipped"][0]["reason"].startswith("resolves to a non-public")


def test_planner_failure_falls_back_to_listed_templates():
    s = settings(MemoryStore()); cve_item(s); asset_item(s)
    r = FakeRunner()
    run_matches(s, [PAIR], r, FakeBedrock("not json", "still not json"), NOW, resolve=PUBLIC)
    assert r.checked == [("web.example.com", ["CVE-2099-0001"])]


def test_timeout_defers_and_does_not_reconcile_unscanned():
    s = settings(MemoryStore()); cve_item(s); asset_item(s)
    f = fx.upsert(s, asset=Asset.from_dict(s.get("ASSET", "a1")), key="CVE-2099-0001", title="t", severity="HIGH", confidence="possible",
                  description="", why="", cve="CVE-2099-0001", evidence={}, now=1)
    ticks = iter(range(0, 10000, 100))
    pairs = [PAIR, dict(PAIR), dict(PAIR)]
    out = run_matches(s, pairs, FakeRunner(), FakeBedrock({"templates": ["CVE-2099-0001"]}), NOW, resolve=PUBLIC, max_seconds=200, clock=lambda: next(ticks))
    assert out["checked"] == 1 and len(out["deferred"]) == 2
    assert s.get("FINDING", safe_id(f["id"]))["status"] == "open"


# ---- recheck ----

def test_recheck_true_when_template_no_longer_matches_and_false_when_it_does():
    s = settings(MemoryStore()); cve_item(s); a = asset_item(s)
    item = fx.upsert(s, asset=a, key="CVE-2099-0001", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                     cve="CVE-2099-0001", evidence={"template_id": "CVE-2099-0001"}, now=1)
    assert recheck_external(s, FakeRunner(), item, NOW, resolve=PUBLIC) is True
    assert recheck_external(s, FakeRunner(hits={"web.example.com": [cve_hit()]}), item, NOW, resolve=PUBLIC) is False


def test_recheck_none_when_not_probeable_or_tool_failed():
    s = settings(MemoryStore()); cve_item(s); a = asset_item(s)
    item = fx.upsert(s, asset=a, key="CVE-2099-0001", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                     cve="CVE-2099-0001", evidence={"template_id": "CVE-2099-0001"}, now=1)
    assert recheck_external(s, FakeRunner(), item, NOW, resolve=lambda h: ["10.0.0.1"]) is None
    assert recheck_external(s, FakeRunner(failed=True), item, NOW, resolve=PUBLIC) is None


def test_recheck_true_when_asset_gone():
    s = settings(MemoryStore()); cve_item(s); a = asset_item(s, gone=True)
    item = fx.upsert(s, asset=a, key="CVE-2099-0001", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                     cve="CVE-2099-0001", evidence={}, now=1)
    assert recheck_external(s, FakeRunner(), item, NOW, resolve=PUBLIC) is True


def test_recheck_possible_reevaluates_version_after_refingerprint():
    s = settings(MemoryStore())
    c = Cve("CVE-2099-0005", "demo", False, 0.5, 8.0, (__import__("attesta.exposure.models", fromlist=["Affected"]).Affected("nginx", None, None, False, "1.24.1", False),), 1)
    s.put("CVE", c.id, c.to_dict()); a = asset_item(s)
    item = fx.upsert(s, asset=a, key=c.id, title="t", severity="HIGH", confidence="possible", description="", why="", cve=c.id,
                     evidence={"product": "nginx"}, now=1)
    fixed = {"web.example.com": {"software": [{"product": "nginx", "version": "1.25.0"}], "ports": [443], "tls": {"protocol": None, "expires": None}}}
    assert recheck_external(s, FakeRunner(fingerprints=fixed), item, NOW, resolve=PUBLIC) is True
    assert recheck_external(s, FakeRunner(), item, NOW, resolve=PUBLIC) is False


def _cdn(s):
    a = next(x for x in discover_assets(full(), 1) if x.host == "cdn.example.com")
    s.put("ASSET", a.id, a.to_dict())
    return a


def test_daily_scan_keeps_cve_findings_for_scanned_assets():
    s = settings(MemoryStore())
    a = _cdn(s)
    confirmed = fx.upsert(s, asset=a, key="CVE-2099-0001", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                          cve="CVE-2099-0001", evidence={"template_id": "CVE-2099-0001"}, now=1)
    run_daily(s, full(), FakeRunner(), INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert s.get("FINDING", safe_id(confirmed["id"]))["status"] == "open"  # only a re-check or a vanished asset resolves a CVE finding


def test_daily_scan_resolves_possible_cve_finding_when_version_leaves_the_range():
    from attesta.exposure.models import Affected
    s = settings(MemoryStore())
    c = Cve("CVE-2099-0005", "demo", False, 0.5, 8.0, (Affected("nginx", None, None, False, "1.24.1", False),), 1)
    s.put("CVE", c.id, c.to_dict())
    a = _cdn(s)
    f = fx.upsert(s, asset=a, key=c.id, title="t", severity="HIGH", confidence="possible", description="", why="", cve=c.id,
                  evidence={"product": "nginx"}, now=1)
    still = FakeRunner()  # nginx 1.24.0 is still affected
    run_daily(s, full(), still, INDEX, FakeBedrock(), NOW, resolve=PUBLIC)
    assert s.get("FINDING", safe_id(f["id"]))["status"] == "open"
    fixed = FakeRunner(fingerprints={"cdn.example.com": {"software": [{"product": "nginx", "version": "1.25.0"}], "ports": [443], "tls": {"protocol": None, "expires": None}}})
    run_daily(s, full(), fixed, INDEX, FakeBedrock(), NOW + 86400, resolve=PUBLIC)
    done = s.get("FINDING", safe_id(f["id"]))
    assert done["status"] == "resolved" and "affected range" in done["history"][-1]["detail"]


def test_daily_records_external_history_snapshot():
    s = settings(MemoryStore())
    run_daily(s, full(), FakeRunner(hits={"d111.cloudfront.net": [hit()], "cdn.example.com": [hit()]}), INDEX,
              FakeBedrock(verdict("confirmed"), verdict("confirmed")), NOW, resolve=PUBLIC)
    (snap,) = s.query("XSCAN")
    assert snap["t"] == NOW and snap["open"] == len(ext(s)) >= 1 and snap["confirmed"] == snap["open"] and snap["possible"] == 0
