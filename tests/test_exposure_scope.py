import pytest

from attesta.exposure.models import Asset
from attesta.exposure.scope import default_resolve, is_blocked_ip, probeable

PUBLIC = "8.8.8.8"  # the documentation ranges count as private for the ipaddress module, so use a real public address


def asset(host="web.example.com", in_scope=True, reason=""):
    return Asset("id", "route53", host, None, None, in_scope, reason)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.9", "169.254.169.254", "::1", "0.0.0.0",
                                "224.0.0.1", "100.64.0.1", "fe80::1", "not-an-ip", ""])
def test_blocked_ips(ip):
    assert is_blocked_ip(ip) is True


def test_public_ip_not_blocked():
    assert is_blocked_ip(PUBLIC) is False and is_blocked_ip("2606:4700:4700::1111") is False


def test_probe_allowed_for_in_scope_public():
    assert probeable(asset(), set(), lambda h: [PUBLIC]) == (True, "")


@pytest.mark.parametrize("addrs", [["10.0.0.5"], ["169.254.169.254"], ["127.0.0.1"], [PUBLIC, "10.0.0.5"], ["::1"]])
def test_probe_refused_when_resolves_to_non_public(addrs):
    ok, why = probeable(asset(), set(), lambda h: addrs)
    assert ok is False and "non-public" in why


def test_probe_refused_when_resolution_fails():
    def boom(h):
        raise OSError("nxdomain")
    assert probeable(asset(), set(), boom)[0] is False
    assert probeable(asset(), set(), lambda h: [])[0] is False


def test_unverified_name_refused_unless_confirmed():
    a = asset("vendor.example.com", in_scope=False, reason="points outside this account")
    ok, why = probeable(a, set(), lambda h: [PUBLIC])
    assert ok is False and "outside this account" in why
    assert probeable(a, {"VENDOR.example.com"}, lambda h: [PUBLIC])[0] is True
    assert probeable(a, {"vendor.example.com"}, lambda h: ["10.0.0.1"])[0] is False  # confirmation never overrides the IP check


@pytest.mark.parametrize("host", ["a.example.com; ls", "a b.example.com", "http://a.example.com", "-oX.example.com", "", "a.example.com\n"])
def test_unsafe_host_strings_refused(host):
    assert probeable(asset(host), set(), lambda h: [PUBLIC])[0] is False


def test_default_resolve_accepts_ip_literal():
    assert default_resolve("8.8.8.8") == ["8.8.8.8"]
