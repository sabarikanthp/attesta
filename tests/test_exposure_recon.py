from attesta.exposure.recon import discover_assets
from attesta.exposure.models import asset_id

ALB = "web-1234.us-east-1.elb.amazonaws.com"
ALB_ARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc"


class Fake:
    def __init__(self, **calls):
        self.calls = calls

    def __getattr__(self, name):
        if name not in self.calls:  # an API this role was never given: fails when called, like a real denied call
            def denied(**kw):
                raise PermissionError(name)
            return denied
        v = self.calls[name]

        def call(**kw):
            if isinstance(v, Exception):
                raise v
            return v(**kw) if callable(v) else v
        return call


def clients(**by_service):
    return lambda name: by_service.get(name) or Fake()


def full():
    return clients(
        route53=Fake(
            list_hosted_zones={"HostedZones": [{"Id": "/hostedzone/Z1", "Name": "example.com.", "Config": {"PrivateZone": False}},
                                               {"Id": "/hostedzone/Z2", "Name": "corp.internal.", "Config": {"PrivateZone": True}}]},
            list_resource_record_sets={"ResourceRecordSets": [
                {"Name": "www.example.com.", "Type": "A", "AliasTarget": {"DNSName": "dualstack." + ALB + "."}},
                {"Name": "docs.example.com.", "Type": "CNAME", "ResourceRecords": [{"Value": "acme-demo.vendor-hosting.example.net."}]},
                {"Name": "ip.example.com.", "Type": "A", "ResourceRecords": [{"Value": "8.8.8.8"}]},
                {"Name": "other.example.com.", "Type": "A", "ResourceRecords": [{"Value": "1.1.1.1"}]},
                {"Name": "*.example.com.", "Type": "CNAME", "ResourceRecords": [{"Value": ALB}]},
                {"Name": "example.com.", "Type": "TXT", "ResourceRecords": [{"Value": "\"v=spf1\""}]},
                {"Name": "example.com.", "Type": "NS", "ResourceRecords": [{"Value": "ns1.example.net."}]}]}),
        elbv2=Fake(describe_load_balancers={"LoadBalancers": [
            {"LoadBalancerArn": ALB_ARN, "DNSName": ALB, "Scheme": "internet-facing"},
            {"LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/int/def", "DNSName": "internal-x.elb.amazonaws.com", "Scheme": "internal"}]}),
        cloudfront=Fake(list_distributions={"DistributionList": {"Items": [
            {"Id": "E1", "ARN": "arn:aws:cloudfront::123456789012:distribution/E1", "DomainName": "d111.cloudfront.net", "Aliases": {"Items": ["cdn.example.com"]}}]}}),
        apigatewayv2=Fake(get_apis={"Items": [{"ApiId": "a1", "ApiEndpoint": "https://a1.execute-api.us-east-1.amazonaws.com"}]},
                          get_domain_names={"Items": [{"DomainName": "api.example.com"}]}),
        ec2=Fake(describe_addresses={"Addresses": [{"PublicIp": "8.8.8.8", "AllocationId": "eipalloc-1"}]},
                 describe_network_interfaces={"NetworkInterfaces": [
                     {"NetworkInterfaceId": "eni-1", "Association": {"PublicIp": "9.9.9.9"}},
                     {"NetworkInterfaceId": "eni-2", "Association": {"PublicIp": "1.2.3.4"}, "RequesterManaged": True},
                     {"NetworkInterfaceId": "eni-3"}]}),
        s3=Fake(list_buckets={"Buckets": [{"Name": "acme-demo-site"}, {"Name": "acme-demo-private"}]},
                get_bucket_website=lambda Bucket: {"IndexDocument": {"Suffix": "index.html"}} if Bucket == "acme-demo-site" else (_ for _ in ()).throw(RuntimeError("NoSuchWebsiteConfiguration")),
                get_bucket_location={"LocationConstraint": None}),
        rds=Fake(describe_db_instances={"DBInstances": [
            {"DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:pub", "Endpoint": {"Address": "pub.abc.us-east-1.rds.amazonaws.com"}, "PubliclyAccessible": True},
            {"DBInstanceArn": "arn:aws:rds:us-east-1:123456789012:db:priv", "Endpoint": {"Address": "priv.abc.us-east-1.rds.amazonaws.com"}, "PubliclyAccessible": False}]}))


def by_host(assets):
    return {a.host: a for a in assets}


def test_alias_to_account_alb_is_in_scope():
    a = by_host(discover_assets(full(), 100))
    assert a["www.example.com"].in_scope is True and a["www.example.com"].source_arn == ALB_ARN
    assert a[ALB].in_scope is True and a[ALB].kind == "alb"


def test_internal_load_balancer_excluded():
    assert "internal-x.elb.amazonaws.com" not in by_host(discover_assets(full(), 100))


def test_cname_to_third_party_is_out_of_scope():
    a = by_host(discover_assets(full(), 100))["docs.example.com"]
    assert a.in_scope is False and "outside this account" in a.reason


def test_a_record_in_scope_only_when_ip_is_account_eip():
    a = by_host(discover_assets(full(), 100))
    assert a["ip.example.com"].in_scope is True and a["other.example.com"].in_scope is False


def test_other_account_resources_discovered():
    a = by_host(discover_assets(full(), 100))
    assert a["d111.cloudfront.net"].kind == "cloudfront" and a["cdn.example.com"].in_scope
    assert a["a1.execute-api.us-east-1.amazonaws.com"].kind == "apigw" and a["api.example.com"].in_scope
    assert a["acme-demo-site.s3-website-us-east-1.amazonaws.com"].kind == "s3site"
    assert "acme-demo-private.s3-website-us-east-1.amazonaws.com" not in a
    assert a["pub.abc.us-east-1.rds.amazonaws.com"].kind == "rds" and "priv.abc.us-east-1.rds.amazonaws.com" not in a
    assert a["9.9.9.9"].kind == "eip" and "1.2.3.4" not in a


def test_private_zone_wildcards_and_non_web_records_skipped():
    hosts = set(by_host(discover_assets(full(), 100)))
    assert not any(h.startswith("*") or h.endswith(".internal") for h in hosts)
    assert "example.com" not in hosts


def test_service_permission_error_is_skipped():
    c = clients(route53=Fake(list_hosted_zones=PermissionError("denied")), elbv2=Fake(describe_load_balancers={"LoadBalancers": [
        {"LoadBalancerArn": ALB_ARN, "DNSName": ALB, "Scheme": "internet-facing"}]}))
    assert [a.host for a in discover_assets(c, 1)] == [ALB]


def test_assets_deduplicated_by_id_and_stamped():
    assets = discover_assets(full(), 123)
    ids = [a.id for a in assets]
    assert len(ids) == len(set(ids)) and all(a.last_seen == 123 for a in assets)
    assert by_host(assets)["8.8.8.8"].id == asset_id("8.8.8.8")
