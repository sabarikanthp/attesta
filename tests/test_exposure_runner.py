import json
import subprocess
from types import SimpleNamespace

import pytest

from attesta.exposure.runner import USER_AGENT, ToolRunner, build_nuclei_cmd

NUCLEI_LINE = json.dumps({"template-id": "CVE-2099-0001", "info": {"name": "Demo nginx flaw", "severity": "high"},
                          "matched-at": "https://web.example.com/demo", "request": "GET /demo " + "A" * 5000, "response": "demo-vulnerable"})
HTTPX_LINES = "\n".join([
    json.dumps({"url": "https://web.example.com", "port": "443", "webserver": "nginx/1.24.0", "tech": ["Nginx:1.24.0", "HSTS", "jQuery:3.6.0"],
                "tls": {"version": "tls12", "not_after": "2099-01-01T00:00:00Z"}}),
    json.dumps({"url": "http://web.example.com", "port": "80", "webserver": "nginx/1.24.0", "tech": []}),
    "not json at all"])


def fake_run(stdout="", returncode=0, raises=None, seen=None):
    def run(cmd, **kw):
        if seen is not None:
            seen.append((cmd, kw))
        if raises:
            raise raises
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)
    return run


def test_cmd_has_rate_limit_user_agent_and_ids():
    cmd = build_nuclei_cmd("web.example.com", ["CVE-2099-0001", "b-2"], 5, "/tmp/t")
    assert cmd[0] == "nuclei" and cmd[cmd.index("-rl") + 1] == "5" and cmd[cmd.index("-c") + 1] == "5"
    assert cmd[cmd.index("-id") + 1] == "CVE-2099-0001,b-2" and "-no-interactsh" in cmd and "-jsonl" in cmd
    assert any(USER_AGENT in part for part in cmd)


@pytest.mark.parametrize("ids", [[], ["a;b"], ["a b"], ["../x"], ["ok", "$(id)"], ["a\nb"]])
def test_cmd_rejects_empty_or_unsafe_ids(ids):
    with pytest.raises(ValueError):
        build_nuclei_cmd("web.example.com", ids, 5, "/tmp/t")


@pytest.mark.parametrize("host", ["-evil.example.com", "a b", "a;b", "", "http://x"])
def test_cmd_rejects_unsafe_host(host):
    with pytest.raises(ValueError):
        build_nuclei_cmd(host, ["ok"], 5, "/tmp/t")


def test_no_shell_and_timeout_set():
    seen = []
    ToolRunner(run=fake_run(NUCLEI_LINE, seen=seen), per_asset_timeout=77).check("web.example.com", ["CVE-2099-0001"])
    cmd, kw = seen[0]
    assert isinstance(cmd, list) and not kw.get("shell") and kw["timeout"] == 77


def test_check_parses_jsonl_into_hits_and_truncates():
    hits = ToolRunner(run=fake_run(NUCLEI_LINE + "\ngarbage\n")).check("web.example.com", ["CVE-2099-0001"])
    assert len(hits) == 1 and hits[0].template_id == "CVE-2099-0001" and hits[0].severity == "high"
    assert hits[0].matched_at == "https://web.example.com/demo" and len(hits[0].request) <= 2000


def test_timeout_returns_partial():
    exc = subprocess.TimeoutExpired(["nuclei"], 1, output=(NUCLEI_LINE + "\n").encode())
    assert len(ToolRunner(run=fake_run(raises=exc)).check("web.example.com", ["CVE-2099-0001"])) == 1


def test_fingerprint_parses_httpx_json():
    fp = ToolRunner(run=fake_run(HTTPX_LINES)).fingerprint("web.example.com")
    assert fp["ports"] == [80, 443]
    assert {"product": "nginx", "version": "1.24.0"} in fp["software"]
    assert {"product": "jquery", "version": "3.6.0"} in fp["software"]
    assert {"product": "hsts", "version": None} in fp["software"]  # unversioned technologies are kept so matching can say "unknown"
    assert fp["tls"]["protocol"] == "tls12" and isinstance(fp["tls"]["expires"], int)


def test_garbage_output_gives_empty_result():
    r = ToolRunner(run=fake_run("???", returncode=1))
    assert r.check("web.example.com", ["x"]) == []
    assert r.fingerprint("web.example.com") == {"software": [], "ports": [], "tls": {"protocol": None, "expires": None}}


def test_missing_binary_gives_empty_result():
    r = ToolRunner(run=fake_run(raises=FileNotFoundError("nuclei")))
    assert r.check("web.example.com", ["x"]) == [] and r.fingerprint("web.example.com")["software"] == []


def test_failed_flag_distinguishes_no_result_from_nothing_found():
    r = ToolRunner(run=fake_run("", returncode=0))
    r.check("web.example.com", ["x"])
    assert r.failed is False
    r2 = ToolRunner(run=fake_run(raises=FileNotFoundError("nuclei")))
    r2.check("web.example.com", ["x"])
    assert r2.failed is True
    r3 = ToolRunner(run=fake_run(raises=subprocess.TimeoutExpired(["nuclei"], 1)))
    r3.fingerprint("web.example.com")
    assert r3.failed is True
    r3.run = fake_run("")  # the flag describes the most recent call only
    r3.check("web.example.com", ["x"])
    assert r3.failed is False
    r4 = ToolRunner(run=fake_run("boom", returncode=2))
    r4.check("web.example.com", ["x"])
    assert r4.failed is True
