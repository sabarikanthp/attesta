import pytest

from attesta.exposure.models import Affected
from attesta.exposure.versions import is_affected, normalize_product, parse_version


def test_range_inclusive_exclusive():
    a = Affected("nginx", None, "1.20.0", True, "1.24.1", False)
    assert is_affected("1.24.0", a) is True
    assert is_affected("1.20.0", a) is True
    assert is_affected("1.24.1", a) is False
    assert is_affected("1.19.9", a) is False


def test_end_inclusive_and_open_ended():
    assert is_affected("2.0", Affected("x", None, None, False, "2.0", True)) is True
    assert is_affected("9.9", Affected("x", None, "1.0", True, None, False)) is True
    assert is_affected("0.9", Affected("x", None, "1.0", False, None, False)) is False


def test_padding_compares_equal_lengths():
    assert is_affected("1.24", Affected("x", None, None, False, "1.24.0", True)) is True


@pytest.mark.parametrize("v", [None, "", "latest", "unknown", "x.y"])
def test_unknown_when_version_unparseable(v):
    assert is_affected(v, Affected("nginx", None, None, False, "1.24.1", False)) is None


def test_odd_suffixes_parse():
    assert parse_version("1.24.0-ubuntu") == (1, 24, 0)
    assert parse_version("2.4.x") == (2, 4)
    assert parse_version("v3.1") == (3, 1)
    assert parse_version(None) is None and parse_version("") is None and parse_version("beta") is None


def test_no_bounds_means_all_versions_affected():
    assert is_affected("1.0", Affected("x", None, None, False, None, False)) is True


def test_normalize_product_aliases():
    assert normalize_product("Apache HTTP Server") == normalize_product("http_server") == normalize_product("apache")
    assert normalize_product("nginx") == normalize_product("NGINX ")
