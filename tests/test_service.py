import json

import pytest

from attesta import api, remediators, service, settings as cfg
from attesta.collect.securityhub import _normalize
from attesta.frameworks import in_scope
from attesta.models import Finding
from attesta.store import MemoryStore
from helpers import FakeBedrock


def raw(i, sev="HIGH", control="S3.8", standard="aws-foundational-security-best-practices"):
    return {"Id": f"arn:finding/{i}", "Title": f"t{i}", "Severity": {"Label": sev}, "Description": "d",
            "Resources": [{"Id": "arn:aws:s3:::bkt", "Type": "AwsS3Bucket"}],
            "Compliance": {"SecurityControlId": control, "RelatedRequirements": ["CC6.1"],
                           "AssociatedStandards": [{"StandardsId": f"standards/{standard}/v/1.0.0"}]}}


class SH:
    def __init__(self, items): self.items = items
    def get_paginator(self, n):
        outer = self
        class P:
            def paginate(self, **kw): yield {"Findings": outer.items}
        return P()
    def get_findings(self, **kw): return {"Findings": self.items}


class S3Fake:
    def __init__(self): self.pab = None
    def get_public_access_block(self, Bucket):
        if self.pab is None: raise RuntimeError("none")
        return {"PublicAccessBlockConfiguration": self.pab}
    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration): self.pab = PublicAccessBlockConfiguration


def make(items, model_replies=()):
    sh, s3, bed = SH(items), S3Fake(), FakeBedrock(*model_replies)
    return {"securityhub": sh, "s3": s3, "bedrock-runtime": bed}, (lambda n, c=None: None)


def clients_of(d):
    return lambda name: d[name]


def test_collector_extracts_standard_and_control():
    f = _normalize(raw(1, standard="nist-800-53"))
    assert f.standards == ("nist-800-53",) and f.security_control == "S3.8"
    assert in_scope(f.standards, ["nist"]) and not in_scope(f.standards, ["soc2"])


def test_settings_validation():
    s = MemoryStore()
    assert cfg.save(s, {"frameworks": ["soc2", "nist"]})["frameworks"] == ["soc2", "nist"]
    for bad in ({"frameworks": ["nope"]}, {"scan_every": "5m"}, {"github_repo": "x"}, {"notify_email": "x"}):
        with pytest.raises(ValueError):
            cfg.save(s, bad)


def test_scan_ranks_new_dedupes_and_resolves_missing():
    store = MemoryStore()
    cfg.save(store, {"model_id": "m"})
    d, _ = make([raw(1, "CRITICAL"), raw(2, "LOW")], [{"ranked": [{"id": "arn:finding/1", "reason": "public data"}]}])
    rec = service.run_scan(store, clients_of(d), force=True)
    assert rec["open"] == 2 and rec["new"] == 2
    rows = service.list_findings(store)
    assert rows[0]["severity"] == "CRITICAL" and rows[0]["why"] == "public data" and rows[0]["auto_fix_available"]
    d["securityhub"].items = [raw(2, "LOW")]  # finding 1 disappears from Security Hub
    d["bedrock-runtime"].replies = [{"ranked": []}]
    rec2 = service.run_scan(store, clients_of(d), force=True)
    assert rec2["open"] == 1 and rec2["new"] == 0
    assert service.summary(store)["resolved"] == 1


def test_scan_respects_schedule():
    store = MemoryStore()
    cfg.save(store, {"scan_every": "off"})
    assert service.run_scan(store, clients_of(make([])[0])) == {"skipped": True}


def test_auto_fix_and_recheck():
    store = MemoryStore()
    cfg.save(store, {"model_id": "m"})
    d, _ = make([raw(1)], [{"ranked": []}])
    c = clients_of(d)
    service.run_scan(store, c, force=True)
    key = service.list_findings(store)[0]["key"]
    out = service.resolve(store, c, key, "auto")
    assert out["status"] == "awaiting_check" and d["s3"].pab["BlockPublicAcls"]
    assert service.recheck(store, c, key)["status"] == "resolved"
    d["s3"].pab = dict(BlockPublicAcls=False)  # drifts back
    d["securityhub"].items = [raw(1)]
    assert service.get_item(store, key)["status"] == "resolved"


def test_scan_auto_fixes_only_when_enabled():
    store = MemoryStore()
    cfg.save(store, {"model_id": "m", "auto_fix": "safe"})
    d, _ = make([raw(1)], [{"ranked": []}])
    rec = service.run_scan(store, clients_of(d), force=True)
    assert rec["auto_fixed"] == 1 and d["s3"].pab


def test_unsupported_control_has_no_auto_fix():
    f = Finding("x", "t", "HIGH", None, "T", security_control="IAM.99")
    assert not remediators.supported(f)
    with pytest.raises(ValueError):
        service.resolve(MemoryStore(), None, "k", "auto", _item={**f.__dict__, "status": "open", "control_ids": [], "standards": []})


def test_api_routes_and_errors():
    store = MemoryStore()
    d = {"store": store, "clients": clients_of(make([])[0]), "lam": None}
    assert api.route("GET", "/api/state", {}, {}, d)["settings"]["setup_complete"] is False
    assert api.route("PUT", "/api/settings", {"frameworks": ["hipaa"]}, {}, d)["frameworks"] == ["hipaa"]
    with pytest.raises(api.NotFound):
        api.route("GET", "/api/nothing", {}, {}, d)
    ev = {"requestContext": {"http": {"method": "PUT", "path": "/api/settings"}}, "body": json.dumps({"scan_every": "bad"})}
    _ctx = api._ctx
    _ctx.update(store=store, clients=d["clients"], lam=None)
    try:
        assert api.handler(ev)["statusCode"] == 400
    finally:
        _ctx.clear()


def test_config_control_has_automatic_fix():
    f = Finding("c", "Config", "CRITICAL", None, "AwsAccount", security_control="Config.1")
    assert remediators.supported(f) and "AWS Config" in remediators.preview(f)
