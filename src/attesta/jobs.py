"""Scheduled scan entry point (EventBridge invokes this hourly; the saved schedule decides whether to run)."""
from __future__ import annotations

import json
import os

from attesta import service
from attesta.api import call_actions
from attesta.store import DynamoStore


def scan_handler(event, context=None):
    import boto3
    sns = boto3.client("sns")
    topic = os.environ.get("TOPIC_ARN")
    notify = (lambda subj, msg: sns.publish(TopicArn=topic, Subject=subj[:90], Message=msg)) if topic else None
    out = service.run_scan(DynamoStore(), service.Clients(), notify, force=bool((event or {}).get("force")), actions=call_actions)
    return json.loads(json.dumps(out))
