import dataclasses

import pytest

from attesta import actions, remediators, service, settings as cfg
from attesta.exposure import findings as fx
from attesta.exposure.models import Asset
from attesta.models import Finding
from attesta.store import MemoryStore
from attesta.validate_ids import safe_id
from helpers import FakeBedrock
from test_service import SH, clients_of, make, raw

SG_ARN = "arn:aws:ec2:::security-group/sg-1"


def rule(lo, hi, cidr="0.0.0.0/0", proto="tcp", v6=None):
    p = {"IpProtocol": proto, "IpRanges": [{"CidrIp": cidr}] if cidr else [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}] if v6 else []}
    if proto != "-1":
        p.update(FromPort=lo, ToPort=hi)
    return p


class EC2:
    def __init__(self, *perms):
        self.perms, self.revoked = list(perms), []

    def describe_security_groups(self, GroupIds):
        return {"SecurityGroups": [{"GroupId": GroupIds[0], "IpPermissions": [dict(p) for p in self.perms]}]}

    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        self.revoked += IpPermissions
        gone = {(p.get("FromPort"), p.get("ToPort"), p["IpProtocol"]) for p in IpPermissions}
        self.perms = [p for p in self.perms if (p.get("FromPort"), p.get("ToPort"), p["IpProtocol"]) not in gone]


def sg_finding(ports=(22, 22)):
    return Finding("ext/a1/open-port/sg-1/22-22", "Port 22 is open", "HIGH", SG_ARN, "alb", security_control="ATTESTA.EXT.OPEN_PORT", target_ports=tuple(ports))


def test_open_port_fix_revokes_only_the_exact_world_open_range():
    ec2 = EC2(rule(22, 22), rule(443, 443), rule(5432, 5432, cidr="10.0.0.0/8"), rule(0, 0, cidr=None, proto="-1", v6=True))
    f = sg_finding()
    assert remediators.supported(f) and "whole internet" in remediators.preview(f)
    assert remediators.verify(f, lambda n: ec2) is False
    res = remediators.apply(f, lambda n: ec2)
    assert [(p["FromPort"], p["ToPort"]) for p in ec2.revoked] == [(22, 22)] and "Removed 1" in res["summary"]
    assert {(p.get("FromPort"), p["IpProtocol"]) for p in ec2.perms} == {(443, "tcp"), (5432, "tcp"), (None, "-1")}
    assert remediators.verify(f, lambda n: ec2) is True


def test_open_port_fix_for_all_traffic_rule_only_touches_protocol_minus_one():
    ec2 = EC2(rule(22, 22), rule(0, 0, cidr=None, proto="-1", v6=True))
    remediators.apply(sg_finding((-1, -1)), lambda n: ec2)
    assert [p["IpProtocol"] for p in ec2.revoked] == ["-1"] and ec2.revoked[0]["Ipv6Ranges"] and not ec2.revoked[0]["IpRanges"]
    assert [p["FromPort"] for p in ec2.perms] == [22]


def test_open_port_fix_never_touches_a_restricted_rule_of_the_same_port():
    ec2 = EC2(rule(22, 22, cidr="203.0.113.0/24"))
    res = remediators.apply(sg_finding(), lambda n: ec2)
    assert ec2.revoked == [] and "Removed 0" in res["summary"]


def test_open_port_without_a_recorded_port_is_refused():
    with pytest.raises(ValueError):
        remediators.apply(sg_finding(()), lambda n: EC2(rule(22, 22)))


def test_actions_handler_rebuilds_finding_with_ports(monkeypatch):
    ec2 = EC2(rule(22, 22))
    monkeypatch.setattr(actions, "_clients", lambda: (lambda n: ec2))
    payload = dataclasses.asdict(sg_finding())  # tuples become lists over JSON; asdict keeps tuple, so force the list form
    payload["target_ports"] = [22, 22]
    actions.handler({"action": "apply_fix", "finding": payload})
    assert len(ec2.revoked) == 1


def test_to_finding_accepts_target_ports_list():
    item = {**dataclasses.asdict(sg_finding()), "target_ports": [22, 22], "status": "open"}
    assert service.to_finding(item).target_ports == (22, 22)


def ext_item(store, status="open", confidence="confirmed", **kw):
    a = Asset("a1", "alb", "web.example.com", None, SG_ARN, True, "", None, 1, 1)
    store.put("ASSET", "a1", a.to_dict())
    item = fx.upsert(store, asset=a, key="demo-admin-panel", title="Admin panel exposed", severity="MEDIUM", confidence=confidence,
                     description="d", why="w", cve=kw.pop("cve", None), evidence=kw.pop("evidence", {"template_id": "demo-admin-panel"}), now=1)
    item["status"] = status
    store.put("FINDING", safe_id(item["id"]), item)
    return item, safe_id(item["id"])


def test_accept_via_resolve_requires_reason_and_range():
    s = MemoryStore()
    _, key = ext_item(s)
    for reason, days in (("", 30), ("  ", 30), ("ok", 0), ("ok", 400)):
        with pytest.raises(ValueError):
            service.resolve(s, None, key, "accept", reason=reason, days=days)
    out = service.resolve(s, None, key, "accept", reason="vendor fix next week", days=14)
    assert out["status"] == "accepted" and out["accepted"]["reason"] == "vendor fix next week" and out["source"] == "external"


def test_recheck_external_resolves_when_check_says_gone():
    s = MemoryStore()
    item, key = ext_item(s)
    out = service.recheck(s, object(), key, external_check=lambda i: True)
    assert out["status"] == "resolved" and out["history"][-1]["event"] == "verified"


def test_recheck_external_that_cannot_check_changes_nothing_and_never_asks_security_hub():
    s = MemoryStore()
    _, key = ext_item(s)
    out = service.recheck(s, object(), key, external_check=lambda i: None)  # clients=object(): any Security Hub call would raise
    assert out["status"] == "open" and out["history"][-1]["detail"] == "no result yet"


def test_recheck_keeps_accepted_status_when_still_present():
    s = MemoryStore()
    _, key = ext_item(s, status="accepted")
    assert service.recheck(s, object(), key, external_check=lambda i: False)["status"] == "accepted"


def test_recheck_of_open_port_finding_uses_the_direct_state_check():
    s = MemoryStore()
    a = Asset("a1", "eip", "9.9.9.9", "9.9.9.9", SG_ARN, True, "", None, 1, 1)
    s.put("ASSET", "a1", a.to_dict())
    item = fx.upsert(s, asset=a, key="open-port/sg-1/22-22", title="t", severity="HIGH", confidence="confirmed", description="", why="",
                     cve=None, evidence={}, target_ports=(22, 22), security_control="ATTESTA.EXT.OPEN_PORT", now=1)
    ec2 = EC2(rule(22, 22))
    assert service.recheck(s, lambda n: ec2, safe_id(item["id"]))["status"] == "open"
    ec2.perms = []
    assert service.recheck(s, lambda n: ec2, safe_id(item["id"]))["status"] == "resolved"


def test_list_findings_source_filter_and_default_source():
    s = MemoryStore()
    ext_item(s)
    s.put("FINDING", "k", {"id": "arn:finding/1", "title": "t", "severity": "HIGH", "resource_arn": None, "resource_type": "x", "status": "open", "history": []})
    assert [r["source"] for r in service.list_findings(s, source="external")] == ["external"]
    assert [r["source"] for r in service.list_findings(s, source="securityhub")] == ["securityhub"]
    assert len(service.list_findings(s)) == 2


def test_summary_keeps_compliance_counts_and_adds_external_counts():
    s = MemoryStore()
    ext_item(s)
    a = Asset("a2", "alb", "two.example.com", None, None, True, "", None, 1, 1)
    s.put("ASSET", "a2", a.to_dict())
    p = fx.upsert(s, asset=a, key="CVE-2099-0001", title="t", severity="HIGH", confidence="possible", description="", why="",
                  cve="CVE-2099-0001", evidence={"kev": True}, now=1)
    acc = fx.upsert(s, asset=a, key="x", title="t", severity="LOW", confidence="confirmed", description="", why="", cve=None, evidence={}, now=1)
    s.put("FINDING", safe_id(acc["id"]), fx.accept(acc, "ok", 5, 1))
    sm = service.summary(s)
    assert sm["open"] == 0 and sm["by_severity"]["HIGH"] == 0  # compliance counts ignore external findings
    assert sm["external"] == {"open": 2, "confirmed": 1, "possible": 1, "kev_open": 1, "accepted": 1}
    assert p["id"] and sm["history"] == []


def test_securityhub_scan_does_not_resolve_or_count_external_findings():
    store = MemoryStore()
    cfg.save(store, {"model_id": "m"})
    item, key = ext_item(store)
    d, _ = make([raw(1, "LOW")], [{"ranked": []}])
    rec = service.run_scan(store, clients_of(d), force=True)
    assert store.get("FINDING", key)["status"] == "open" and rec["open"] == 1 and rec["new"] == 1
