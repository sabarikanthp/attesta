"""Asset discovery from read-only AWS calls. Plain code, no model involved.

An asset is in scope only when it is an account resource or a DNS name that leads to one.
Everything else is listed but marked unverified, and scope.probeable() refuses to probe it.
"""
from __future__ import annotations

from attesta.exposure.models import Asset, asset_id

MAX_BUCKETS = 200
OUTSIDE = "points outside this account"


def _safe(fn, *a, fail=None, kind=None, **kw):
    """Call an AWS API; None on any error. When a `fail` set is given, the kind of asset the call lists is recorded as unreadable."""
    try:
        return fn(*a, **kw)
    except Exception:
        if fail is not None and kind:
            fail.add(kind)
        return None


def _norm(name: str) -> str:
    n = (name or "").strip().rstrip(".").lower()
    return n[len("dualstack."):] if n.startswith("dualstack.") else n


def _asset(kind, host, arn, now, in_scope=True, reason="", ip=None) -> Asset:
    return Asset(asset_id(host), kind, host, ip, arn, in_scope, reason, None, now, 0)


def _owned_resources(c, now, fail=None) -> list[Asset]:
    out: list[Asset] = []
    d = _safe(c("cloudfront").list_distributions, fail=fail, kind="cloudfront") or {}
    for dist in (d.get("DistributionList") or {}).get("Items") or []:
        out.append(_asset("cloudfront", _norm(dist["DomainName"]), dist.get("ARN"), now))
        for alias in (dist.get("Aliases") or {}).get("Items") or []:
            out.append(_asset("cloudfront", _norm(alias), dist.get("ARN"), now))
    d = _safe(c("elbv2").describe_load_balancers, fail=fail, kind="alb") or {}
    for lb in d.get("LoadBalancers") or []:
        if lb.get("Scheme") == "internet-facing":
            out.append(_asset("alb", _norm(lb["DNSName"]), lb.get("LoadBalancerArn"), now))
    api = c("apigatewayv2")
    for a in (_safe(api.get_apis, fail=fail, kind="apigw") or {}).get("Items") or []:
        host = _norm(str(a.get("ApiEndpoint", "")).split("://")[-1].split("/")[0])
        if host:
            out.append(_asset("apigw", host, None, now))
    for dn in (_safe(api.get_domain_names, fail=fail, kind="apigw") or {}).get("Items") or []:
        out.append(_asset("apigw", _norm(dn["DomainName"]), None, now))
    ec2 = c("ec2")
    for a in (_safe(ec2.describe_addresses, fail=fail, kind="eip") or {}).get("Addresses") or []:
        if a.get("PublicIp"):
            alloc = a.get("AllocationId")
            out.append(_asset("eip", a["PublicIp"], f"arn:aws:ec2:::eip-allocation/{alloc}" if alloc else None, now, ip=a["PublicIp"]))
    for n in (_safe(ec2.describe_network_interfaces, fail=fail, kind="eip") or {}).get("NetworkInterfaces") or []:
        ip = (n.get("Association") or {}).get("PublicIp")
        if ip and not n.get("RequesterManaged"):
            out.append(_asset("eip", ip, f"arn:aws:ec2:::network-interface/{n.get('NetworkInterfaceId')}", now, ip=ip))
    s3 = c("s3")
    for b in ((_safe(s3.list_buckets, fail=fail, kind="s3site") or {}).get("Buckets") or [])[:MAX_BUCKETS]:
        name = b["Name"]
        if _safe(s3.get_bucket_website, Bucket=name) is None:
            continue
        region = ((_safe(s3.get_bucket_location, Bucket=name) or {}).get("LocationConstraint")) or "us-east-1"
        out.append(_asset("s3site", f"{name}.s3-website-{region}.amazonaws.com", f"arn:aws:s3:::{name}", now))
    for db in (_safe(c("rds").describe_db_instances, fail=fail, kind="rds") or {}).get("DBInstances") or []:
        host = (db.get("Endpoint") or {}).get("Address")
        if host and db.get("PubliclyAccessible"):
            out.append(_asset("rds", _norm(host), db.get("DBInstanceArn"), now))
    return out


def _dns_assets(c, owned: dict[str, Asset], now, fail=None) -> list[Asset]:
    r53 = c("route53")
    zones = (_safe(r53.list_hosted_zones, fail=fail, kind="route53") or {}).get("HostedZones") or []
    out: list[Asset] = []
    for z in zones:
        if (z.get("Config") or {}).get("PrivateZone"):
            continue
        kw = {"HostedZoneId": z["Id"]}
        while True:
            page = _safe(r53.list_resource_record_sets, fail=fail, kind="route53", **kw)
            if not page:
                break
            for rec in page.get("ResourceRecordSets") or []:
                name = _norm(rec.get("Name", ""))
                if rec.get("Type") not in ("A", "AAAA", "CNAME") or not name or name.startswith("*"):
                    continue
                targets = [_norm((rec.get("AliasTarget") or {}).get("DNSName", ""))] if rec.get("AliasTarget") else \
                          [_norm(v.get("Value", "")) for v in rec.get("ResourceRecords") or []]
                hit = [owned[t] for t in targets if t in owned]
                if targets and len(hit) == len(targets):
                    out.append(_asset("route53", name, hit[0].source_arn, now))
                else:
                    out.append(_asset("route53", name, None, now, False, OUTSIDE))
            if not page.get("IsTruncated"):
                break
            kw.update(StartRecordName=page.get("NextRecordName"), StartRecordType=page.get("NextRecordType"))
    return out


def discover_assets(clients, now: int, failed: set | None = None) -> list[Asset]:
    """`failed`, when given, is filled with the asset kinds whose listing call failed (so callers do not read "missing" as "gone")."""
    resources = _owned_resources(clients, now, failed)
    owned = {a.host.lower(): a for a in resources}
    merged: dict[str, Asset] = {}
    for a in resources:
        merged.setdefault(a.id, a)
    for a in _dns_assets(clients, owned, now, failed):
        prev = merged.get(a.id)
        if prev is None:
            merged[a.id] = a
        elif prev.kind == "route53" and not a.in_scope:  # one record set outside the account taints the whole name
            merged[a.id] = a
    return list(merged.values())
