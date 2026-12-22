from pathlib import Path

from attesta.exposure.templates import build_index, parse_template, safe_template

T = Path(__file__).parent / "fixtures" / "templates"


def meta(name):
    return parse_template((T / name).read_text("utf-8"))


def test_accepts_plain_http_cve():
    assert safe_template(meta("cve-safe.yaml")) is True


def test_safe_template_rejects_intrusive_tag():
    assert safe_template(meta("cve-intrusive.yaml")) is False
    for tag in ("dos", "fuzz", "brute-force", "bruteforce"):
        assert safe_template({"id": "x", "info": {"tags": ["cve", tag], "severity": "high"}, "http": []}) is False


def test_rejects_code_headless_javascript_protocols():
    assert safe_template(meta("cve-code.yaml")) is False and safe_template(meta("cve-headless.yaml")) is False
    assert safe_template({"id": "x", "info": {"tags": ["cve"]}, "javascript": []}) is False
    assert safe_template({"id": "x", "info": {"tags": ["cve"]}, "http": [], "tcp": [], "code": []}) is False


def test_rejects_out_of_band_and_fuzzing():
    assert safe_template(meta("cve-oob.yaml")) is False
    assert safe_template(meta("cve-fuzz.yaml")) is False


def test_rejects_templates_without_a_protocol_or_with_unsafe_id():
    assert safe_template({"id": "x", "info": {"tags": ["cve"]}}) is False
    assert safe_template({"id": "x;rm -rf", "info": {"tags": ["cve"]}, "http": []}) is False


def test_legacy_keys_map_to_allowed_protocols():
    assert parse_template("id: a\ninfo:\n  tags: cve\nrequests:\n  - method: GET\n")["http"] is not None
    assert safe_template(parse_template("id: a\ninfo:\n  tags: cve\nrequests:\n  - method: GET\n")) is True
    assert safe_template(parse_template("id: a\ninfo:\n  tags: cve\nfile:\n  - extensions: [all]\n")) is False


def test_build_index_maps_cve_ids_and_skips_unsafe():
    idx = build_index(T)
    assert idx.cve == {"CVE-2099-0001": ["CVE-2099-0001"]}
    assert idx.exposure == ["demo-admin-panel"]


def test_build_index_skips_unparseable_files_and_missing_dir(tmp_path):
    assert build_index(T).cve  # broken.yaml present in the fixtures and ignored
    assert build_index(tmp_path / "nope").cve == {}
