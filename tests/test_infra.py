import json
from pathlib import Path

TF = Path(__file__).parent.parent / "infra" / "terraform"
ASL = json.loads((TF / "state_machine.asl.json.tftpl").read_text().replace("${timeout}", "60"))


def test_task_states_have_catch_and_failure_paths_skip_delivery():
    for name, st in ASL["States"].items():
        if st["Type"] == "Task" and not name.startswith("Report"):
            assert st["Catch"], name
        if name.startswith("Report"):
            assert st["Next"] == "Failed"
    assert "Deliver" not in json.dumps({k: v for k, v in ASL["States"].items() if k.startswith("Report")})


def test_approval_waits_for_token_with_timeout():
    a = ASL["States"]["Approval"]
    assert a["Resource"].endswith("waitForTaskToken") and a["TimeoutSeconds"]


def test_agent_role_has_no_writes_beyond_reports_and_sns():
    text = (TF / "iam.tf").read_text()
    writes = [l for l in text.splitlines() if '"' in l and any(v in l for v in (":Put", ":Create", ":Delete", ":Update"))]
    assert all("s3:PutObject" in l or "logs:" in l for l in writes)
