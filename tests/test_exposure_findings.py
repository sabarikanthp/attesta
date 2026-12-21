import pytest

from attesta.exposure import findings as fx
from attesta.exposure.models import Asset
from attesta.store import MemoryStore
from attesta.validate_ids import safe_id

DAY = 86400


def asset(aid="a1", host="web.example.com"):
    return Asset(aid, "alb", host, None, "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc", True, "", None, 1, 1)


def mk(store, a=None, key="CVE-2099-0001", confidence="confirmed", now=1000, **kw):
    a = a or asset()
    if store.get("ASSET", a.id) is None:
        store.put("ASSET", a.id, a.to_dict())
    return fx.upsert(store, asset=a, key=key, title="Demo flaw", severity="HIGH", confidence=confidence, description="d", why="w",
                     cve=key if key.startswith("CVE") else None, evidence={"matched_at": "https://web.example.com/demo"}, now=now, **kw)


def stored(store, item):
    return store.get("FINDING", safe_id(item["id"]))


def test_upsert_creates_then_refreshes():
    s = MemoryStore()
    item = mk(s)
    assert item["id"] == fx.external_id("a1", "CVE-2099-0001") == "ext/a1/CVE-2099-0001"
    assert item["source"] == "external" and item["status"] == "open" and item["confidence"] == "confirmed"
    assert item["resource_type"] == "alb" and item["history"][0]["event"] == "detected"
    again = mk(s, now=2000)
    assert again["first_seen"] == 1000 and again["last_seen"] == 2000 and len(stored(s, again)["history"]) == 1


def test_possible_does_not_downgrade_confirmed_but_upgrades_possible():
    s = MemoryStore()
    mk(s)
    assert mk(s, confidence="possible", now=2000)["confidence"] == "confirmed"
    s2 = MemoryStore()
    mk(s2, confidence="possible")
    up = mk(s2, confidence="confirmed", now=2000)
    assert up["confidence"] == "confirmed" and up["history"][-1]["event"] == "confirmed"


def test_resolved_finding_reappears():
    s = MemoryStore()
    item = mk(s)
    fx.reconcile(s, {"a1"}, set(), 2000)
    back = mk(s, now=3000)
    assert back["status"] == "open" and back["history"][-1]["event"] == "reappeared"


def test_reconcile_resolves_only_scanned_assets():
    s = MemoryStore()
    a1, a2 = mk(s, asset("a1", "one.example.com")), mk(s, asset("a2", "two.example.com"))
    resolved = fx.reconcile(s, {"a1"}, set(), 2000)
    assert resolved == [a1["id"]] and stored(s, a1)["status"] == "resolved" and stored(s, a2)["status"] == "open"


def test_reconcile_keeps_findings_that_are_still_current():
    s = MemoryStore()
    a1 = mk(s)
    assert fx.reconcile(s, {"a1"}, {a1["id"]}, 2000) == [] and stored(s, a1)["status"] == "open"


def test_reconcile_resolves_when_asset_gone():
    s = MemoryStore()
    a = asset("a3", "gone.example.com")
    item = mk(s, a)
    assert fx.reconcile(s, set(), set(), 2000) == [] and stored(s, item)["status"] == "open"  # asset still known, simply not scanned
    s.put("ASSET", "a3", {**a.to_dict(), "gone": True})
    assert fx.reconcile(s, set(), set(), 3000) == [item["id"]]
    assert "no longer found" in stored(s, item)["history"][-1]["detail"]


def test_reconcile_ignores_securityhub_findings():
    s = MemoryStore()
    s.put("FINDING", "k", {"id": "sh/1", "status": "open", "history": []})
    assert fx.reconcile(s, {"a1"}, set(), 5) == [] and s.get("FINDING", "k")["status"] == "open"


@pytest.mark.parametrize("reason,days", [("", 30), ("   ", 30), ("ok", 0), ("ok", 366), ("ok", -5)])
def test_accept_requires_reason_and_range(reason, days):
    with pytest.raises(ValueError):
        fx.accept(mk(MemoryStore()), reason, days, 1000)


def test_accept_sets_status_and_expiry():
    item = fx.accept(mk(MemoryStore()), " vendor patch scheduled ", 30, 1000)
    assert item["status"] == "accepted" and item["accepted"] == {"reason": "vendor patch scheduled", "until": 1000 + 30 * DAY}
    assert item["history"][-1]["event"] == "risk_accepted"


def test_expired_acceptance_reopens():
    s = MemoryStore()
    item = fx.accept(mk(s), "ok", 1, 1000)
    s.put("FINDING", safe_id(item["id"]), item)
    assert fx.expire_accepted(s, 1000 + DAY - 1) == []
    assert fx.expire_accepted(s, 1000 + DAY) == [item["id"]]
    back = stored(s, item)
    assert back["status"] == "open" and back["history"][-1]["event"] == "acceptance_expired"


def test_valid_acceptance_survives_rescan():
    s = MemoryStore()
    item = fx.accept(mk(s), "ok", 30, 1000)
    s.put("FINDING", safe_id(item["id"]), item)
    again = mk(s, now=2000)
    assert again["status"] == "accepted" and stored(s, again)["accepted"]["reason"] == "ok"
    assert fx.reconcile(s, {"a1"}, {item["id"]}, 2000) == []
