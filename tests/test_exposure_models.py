import pytest

from attesta import settings as cfg
from attesta.exposure.models import Affected, Asset, Cve, asset_id
from attesta.store import MemoryStore


def test_settings_external_defaults():
    s = cfg.load(MemoryStore())
    assert s["external_scan"] is False and s["feed_every"] == "1h" and s["kev_email"] is True
    assert s["external_rate"] == 5 and s["max_assets_per_run"] == 25
    assert s["feed_token_budget"] == 20000 and s["confirmed_assets"] == []


@pytest.mark.parametrize("patch", [
    {"external_rate": 0}, {"external_rate": 21}, {"max_assets_per_run": 101}, {"max_assets_per_run": 0},
    {"feed_every": "5m"}, {"external_scan": "yes"}, {"kev_email": 1}, {"confirmed_assets": "a.example.com"},
    {"feed_token_budget": 999}, {"feed_token_budget": 200001},
])
def test_settings_external_validation(patch):
    with pytest.raises(ValueError):
        cfg.validate(patch)


def test_settings_external_valid_values_pass():
    out = cfg.validate({"external_scan": True, "external_rate": 10, "confirmed_assets": ["a.example.com"]})
    assert out == {"external_scan": True, "external_rate": 10, "confirmed_assets": ["a.example.com"]}


def test_asset_roundtrip():
    a = Asset("abc", "alb", "web.example.com", "198.51.100.10", "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/x/1",
              True, "", {"software": [{"product": "nginx", "version": "1.24.0"}], "ports": [443], "tls": {"protocol": "TLSv1.3", "expires": 1}}, 5, 6)
    assert Asset.from_dict(a.to_dict()) == a


def test_cve_roundtrip():
    c = Cve("CVE-2025-0001", "demo", True, 0.5, 9.8, (Affected("nginx", None, "1.0", True, "1.24.1", False),), 10, ("t1",))
    assert Cve.from_dict(c.to_dict()) == c


def test_asset_id_is_stable_and_case_insensitive():
    assert asset_id("Web.Example.com") == asset_id("web.example.com") and len(asset_id("x")) == 24
