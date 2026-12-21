"""Lambda entry points: the scheduled compliance scan, the hourly feed check and the exposure scanner."""
from __future__ import annotations

import json
import os

from attesta import service, settings as cfg
from attesta.api import call_actions
from attesta.exposure import matching, scan
from attesta.store import DynamoStore
from attesta.validate_ids import safe_id

CHUNK = 10  # scanner invocations carry at most this many (asset, CVE) pairs so each finishes well inside its time limit


def _notifier(sns, topic):
    return (lambda subj, msg: sns.publish(TopicArn=topic, Subject=subj[:90], Message=msg)) if (sns and topic) else None


def scan_handler(event, context=None):
    import boto3
    sns = boto3.client("sns")
    notify = _notifier(sns, os.environ.get("TOPIC_ARN"))
    out = service.run_scan(DynamoStore(), service.Clients(), notify, force=bool((event or {}).get("force")), actions=call_actions)
    return json.loads(json.dumps(out))


def _invoker(lam):
    """Hands (asset, CVE) pairs to the scanner Lambda asynchronously. Without a scanner they are dropped."""
    def invoke(pairs: list[dict]) -> None:
        fn = os.environ.get("SCANNER_FN")
        if not fn:
            return
        for i in range(0, len(pairs), CHUNK):
            lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps({"mode": "matches", "pairs": pairs[i:i + CHUNK]}).encode())
    return invoke


def feeds_handler(event, context=None, deps=None):
    d = deps
    if d is None:
        import boto3
        from attesta.exposure.feeds import default_http
        d = {"store": DynamoStore(), "lam": boto3.client("lambda"), "bedrock": service.Clients()("bedrock-runtime"),
             "sns": boto3.client("sns"), "http": default_http}
    from attesta.exposure import findings as exposure_findings
    exposure_findings.expire_accepted(d["store"], service.now())  # acceptance ends on time even when the outside view is switched off
    out = matching.run_feeds(d["store"], d["http"], _invoker(d["lam"]), _notifier(d.get("sns"), os.environ.get("TOPIC_ARN")), service.now(),
                             d["bedrock"], guardrail=service._guard(), force=bool((event or {}).get("force")), api_key=os.environ.get("NVD_API_KEY"))
    return json.loads(json.dumps(out))


def scanner_handler(event, context=None, deps=None):
    d = deps
    templates = os.environ.get("TEMPLATES_DIR", "/opt/templates")
    if d is None:
        import boto3
        from attesta.exposure.runner import ToolRunner
        clients = service.Clients()
        d = {"store": DynamoStore(), "clients": clients, "bedrock": clients("bedrock-runtime"), "lam": boto3.client("lambda"),
             "sns": boto3.client("sns"), "runner_factory": lambda rate: ToolRunner(rate=rate, templates_dir=templates)}
    store, mode = d["store"], (event or {}).get("mode", "daily")
    runner = d["runner_factory"](int(cfg.load(store)["external_rate"]))
    guard = service._guard()
    if mode == "daily":
        from attesta.exposure.templates import build_index
        index = d.get("index") or build_index(templates)
        out = scan.run_daily(store, d["clients"], runner, index, d["bedrock"], service.now(), guardrail=guard,
                             invoke_scanner=_invoker(d["lam"]), notify=_notifier(d.get("sns"), os.environ.get("TOPIC_ARN")))
    elif mode == "matches":
        from attesta.exposure.templates import build_index
        index = d.get("index") or build_index(templates)
        allowed = {t for ids in index.cve.values() for t in ids}
        out = scan.run_matches(store, event.get("pairs", []), runner, d["bedrock"], service.now(), guardrail=guard,
                               allowed=allowed, **({"clock": d["clock"]} if "clock" in d else {}))
        if out.get("deferred"):
            (d.get("requeue") or _invoker(d["lam"]))(out["deferred"])
    elif mode == "recheck":
        item = store.get("FINDING", event.get("finding_key", ""))
        if not item:
            raise ValueError("finding not found")
        out = {"result": scan.recheck_external(store, runner, item, service.now())}
    else:
        raise ValueError(f"unknown scanner mode {mode}")
    return json.loads(json.dumps(out))
