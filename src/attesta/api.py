"""HTTP API behind the web UI (API Gateway HTTP API + Lambda, JWT-authorized)."""
from __future__ import annotations

import json
import os
import re

from attesta import service, settings as cfg
from attesta.exposure import views
from attesta.frameworks import catalog, standards_for
from attesta.store import DynamoStore
from attesta.validate_ids import safe_id

class NotFound(Exception):
    pass


_ctx: dict = {}


def _deps():
    if not _ctx:
        import boto3
        _ctx.update(store=DynamoStore(), clients=service.Clients(), lam=boto3.client("lambda"))
    return _ctx


def call_actions(payload: dict) -> dict:
    d = _deps()
    r = d["lam"].invoke(FunctionName=os.environ["ACTIONS_FN"], Payload=json.dumps(payload).encode())
    out = json.loads(r["Payload"].read() or b"{}")
    if r.get("FunctionError"):
        raise RuntimeError(out.get("errorMessage", "action failed"))
    return out


def _external_check(d, item) -> bool | None:
    """Ask the scanner Lambda (the only place the probe tools exist) to re-run the check. No scanner, no answer."""
    fn = os.environ.get("SCANNER_FN")
    if not fn:
        return None
    r = d["lam"].invoke(FunctionName=fn, InvocationType="RequestResponse",
                        Payload=json.dumps({"mode": "recheck", "finding_key": safe_id(item["id"])}).encode())
    out = json.loads(r["Payload"].read() or b"{}")
    return None if r.get("FunctionError") else out.get("result")


def setup_checks(clients, s) -> list[dict]:
    checks = []

    def add(key, title, ok, detail, fix=None):
        checks.append({"key": key, "title": title, "ok": ok, "detail": detail, "fix": fix})
    try:
        clients("securityhub").describe_hub()
        add("securityhub", "Security Hub", True, "Turned on.")
        enabled = {x["StandardsArn"] for x in clients("securityhub").get_enabled_standards().get("StandardsSubscriptions", [])}
        want = standards_for(s["frameworks"])
        missing = [w for w in want if not any(f"/{w}/" in e for e in enabled)]
        add("standards", "Compliance checks for your frameworks", not missing,
            "All selected checks are enabled." if not missing else "Some checks for your frameworks are not turned on yet.", "enable_standards" if missing else None)
    except Exception:
        add("securityhub", "Security Hub", False, "Security Hub is not turned on in this region.", "enable_standards")
    try:
        rec = clients("config").describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
        ok = any(r.get("recording") for r in rec)
        add("config", "AWS Config recording", ok, "Recording." if ok else "Needed so Security Hub can inspect your resources.", None if ok else "enable_config")
    except Exception as e:
        add("config", "AWS Config recording", False, str(e)[:120], "enable_config")
    try:
        clients("bedrock-runtime").converse(modelId=s["model_id"], messages=[{"role": "user", "content": [{"text": "ok"}]}], inferenceConfig={"maxTokens": 5})
        add("model", "AI model access", True, "Working.")
    except Exception as e:
        add("model", "AI model access", False, "Cannot use the AI model. Enable model access in the Bedrock console. " + str(e)[:100])
    return checks


def _json(code, body):
    return {"statusCode": code, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def route(method, path, body, query, d=None):
    d = d or _deps()
    store, clients = d["store"], d["clients"]
    if (method, path) == ("GET", "/api/state"):
        return {"settings": cfg.load(store), "summary": service.summary(store), "frameworks": catalog(), "intervals": list(cfg.INTERVALS)}
    if (method, path) == ("PUT", "/api/settings"):
        s = cfg.save(store, body)
        if body.get("notify_email") and os.environ.get("TOPIC_ARN"):
            d.get("sns", lambda: __import__("boto3").client("sns"))().subscribe(TopicArn=os.environ["TOPIC_ARN"], Protocol="email", Endpoint=body["notify_email"])
        return s
    if (method, path) == ("PUT", "/api/github-token"):
        call_actions({"action": "save_github_token", "token": body["token"]})
        return {"ok": True}
    if (method, path) == ("POST", "/api/setup/check"):
        return {"checks": setup_checks(clients, cfg.load(store))}
    if (method, path) == ("POST", "/api/setup/fix"):
        what = body["fix"]
        if what == "enable_standards":
            call_actions({"action": "enable_standards", "standards": sorted(standards_for(cfg.load(store)["frameworks"]))})
        elif what == "enable_config":
            call_actions({"action": "enable_config"})
        else:
            raise ValueError("unknown fix")
        return {"ok": True}
    if (method, path) == ("POST", "/api/setup/complete"):
        return cfg.save(store, {"setup_complete": True})
    if (method, path) == ("POST", "/api/scan"):
        d["lam"].invoke(FunctionName=os.environ["SCAN_FN"], InvocationType="Event", Payload=json.dumps({"force": True}).encode())
        return {"started": True}
    if (method, path) == ("GET", "/api/findings"):
        return {"findings": service.list_findings(store, query.get("status"), query.get("severity"), query.get("framework"), query.get("source"))}
    if (method, path) == ("GET", "/api/exposure"):
        return views.exposure(store, service.now())
    if (method, path) == ("GET", "/api/assets"):
        return {"assets": views.assets(store)}
    if (method, path) == ("GET", "/api/threats"):
        return {"cves": views.threats(store)}
    if (method, path) == ("POST", "/api/exposure/scan"):
        if not cfg.load(store)["external_scan"]:
            raise ValueError("turn on the external scan in Settings first")
        if not os.environ.get("SCANNER_FN"):
            raise ValueError("the scanner is not deployed; see the deployment notes")
        d["lam"].invoke(FunctionName=os.environ["SCANNER_FN"], InvocationType="Event", Payload=json.dumps({"mode": "daily"}).encode())
        return {"started": True}
    m = re.fullmatch(r"/api/assets/(%s)/(confirm|unconfirm)" % views.ID_PATTERN, path)
    if m and method == "POST":
        return views.set_confirmed(store, m.group(1), m.group(2) == "confirm")
    if (method, path) == ("GET", "/api/evidence"):
        return service.evidence(store, clients, query["framework"])
    m = re.fullmatch(r"/api/findings/([0-9a-f]{24})(?:/(guide|resolve|recheck))?", path)
    if m:
        key, act = m.groups()
        if method == "GET" and not act:
            return service.public(service.get_item(store, key))
        if method == "POST" and act == "guide":
            return service.build_guide(store, clients, key)
        if method == "POST" and act == "resolve":
            mode = body["mode"]
            repo = cfg.load(store)["github_repo"]
            if mode == "pr" and not repo:
                raise ValueError("add a GitHub repository in Settings first")
            fn = (lambda p: call_actions({**p, "repo": repo})) if mode == "pr" else call_actions
            return service.resolve(store, clients, key, mode, actions=fn, reason=str(body.get("reason", "")), days=int(body.get("days", 30)))
        if method == "POST" and act == "recheck":
            return service.recheck(store, clients, key, actions=call_actions, external_check=lambda item: _external_check(d, item))
    raise NotFound("not found")


def handler(event, context=None):
    http = event["requestContext"]["http"]
    if http["method"] == "OPTIONS":
        return {"statusCode": 204, "headers": {}, "body": ""}
    body = json.loads(event["body"]) if event.get("body") else {}
    try:
        return _json(200, route(http["method"], http["path"], body, event.get("queryStringParameters") or {}))
    except NotFound:
        return _json(404, {"error": "not found"})
    except (ValueError, KeyError) as e:
        return _json(400, {"error": str(e).strip("'") or "bad request"})
    except Exception as e:
        return _json(500, {"error": f"{type(e).__name__}: {str(e)[:200]}"})
