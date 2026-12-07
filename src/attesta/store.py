"""Tiny key-value store. Items are JSON documents addressed by (pk, sk)."""
from __future__ import annotations

import json
import os


class MemoryStore:
    def __init__(self):
        self.items: dict[tuple[str, str], dict] = {}

    def get(self, pk, sk):
        v = self.items.get((pk, sk))
        return json.loads(json.dumps(v)) if v is not None else None

    def put(self, pk, sk, data):
        self.items[(pk, sk)] = json.loads(json.dumps(data))

    def query(self, pk, prefix=""):
        return [json.loads(json.dumps(v)) for (p, s), v in sorted(self.items.items()) if p == pk and s.startswith(prefix)]


class DynamoStore:
    def __init__(self, table=None):
        import boto3
        self.t = boto3.resource("dynamodb").Table(table or os.environ["TABLE_NAME"])

    def get(self, pk, sk):
        r = self.t.get_item(Key={"pk": pk, "sk": sk}).get("Item")
        return json.loads(r["d"]) if r else None

    def put(self, pk, sk, data):
        self.t.put_item(Item={"pk": pk, "sk": sk, "d": json.dumps(data)})

    def query(self, pk, prefix=""):
        from boto3.dynamodb.conditions import Key
        cond = Key("pk").eq(pk) & Key("sk").begins_with(prefix) if prefix else Key("pk").eq(pk)
        out, kw = [], {"KeyConditionExpression": cond}
        while True:
            r = self.t.query(**kw)
            out += [json.loads(i["d"]) for i in r["Items"]]
            if "LastEvaluatedKey" not in r:
                return out
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
