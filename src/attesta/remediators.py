"""Vetted automatic fixes. Fixed, reviewed code keyed by Security Hub control id; no model-written commands."""
from __future__ import annotations

_PAB = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
_ADMIN_PORTS = (22, 3389)


def _bucket(f):
    return (f.resource_arn or "").split(":::")[-1].split("/")[0]


def _sg(f):
    return (f.resource_arn or "").rsplit("/", 1)[-1]


def _open_rules(sg: dict) -> list[dict]:
    out = []
    for p in sg.get("IpPermissions", []):
        if p.get("FromPort") in _ADMIN_PORTS or p.get("IpProtocol") == "-1":
            v4 = [r for r in p.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
            v6 = [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if v4 or v6:
                out.append({**{k: p[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in p}, "IpRanges": v4, "Ipv6Ranges": v6})
    return out


def _s3_pab_apply(f, c):
    s3 = c("s3")
    try:
        before = s3.get_public_access_block(Bucket=_bucket(f))["PublicAccessBlockConfiguration"]
    except Exception:
        before = None
    s3.put_public_access_block(Bucket=_bucket(f), PublicAccessBlockConfiguration=_PAB)
    return {"summary": f"Blocked all public access on bucket {_bucket(f)}.", "before": before}


def _s3_pab_verify(f, c):
    try:
        return all(c("s3").get_public_access_block(Bucket=_bucket(f))["PublicAccessBlockConfiguration"].values())
    except Exception:
        return False


def _ver_apply(f, c):
    before = c("s3").get_bucket_versioning(Bucket=_bucket(f)).get("Status")
    c("s3").put_bucket_versioning(Bucket=_bucket(f), VersioningConfiguration={"Status": "Enabled"})
    return {"summary": f"Turned on versioning for bucket {_bucket(f)}.", "before": before}


def _ver_verify(f, c):
    return c("s3").get_bucket_versioning(Bucket=_bucket(f)).get("Status") == "Enabled"


def _sg_apply(f, c):
    ec2 = c("ec2")
    sg = ec2.describe_security_groups(GroupIds=[_sg(f)])["SecurityGroups"][0]
    rules = _open_rules(sg)
    if rules:
        ec2.revoke_security_group_ingress(GroupId=_sg(f), IpPermissions=rules)
    return {"summary": f"Removed {len(rules)} rule(s) open to the whole internet from {_sg(f)}.", "before": rules}


def _sg_verify(f, c):
    return not _open_rules(c("ec2").describe_security_groups(GroupIds=[_sg(f)])["SecurityGroups"][0])


def _ext_rules(sg: dict, ports: tuple[int, ...]) -> list[dict]:
    """World-open rules that match exactly the reported range: (from, to), or (-1, -1) for an all-traffic rule."""
    if len(ports) != 2:
        raise ValueError("no port range was recorded for this finding")
    out = []
    for p in sg.get("IpPermissions", []):
        same = p.get("IpProtocol") == "-1" if tuple(ports) == (-1, -1) else (p.get("FromPort"), p.get("ToPort")) == tuple(ports)
        v4 = [r for r in p.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        v6 = [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        if same and (v4 or v6):
            out.append({**{k: p[k] for k in ("IpProtocol", "FromPort", "ToPort") if k in p}, "IpRanges": v4, "Ipv6Ranges": v6})
    return out


def _ext_port_apply(f, c):
    ec2 = c("ec2")
    rules = _ext_rules(ec2.describe_security_groups(GroupIds=[_sg(f)])["SecurityGroups"][0], f.target_ports)
    if rules:
        ec2.revoke_security_group_ingress(GroupId=_sg(f), IpPermissions=rules)
    return {"summary": f"Removed {len(rules)} rule(s) open to the whole internet from {_sg(f)}.", "before": rules}


def _ext_port_verify(f, c):
    return not _ext_rules(c("ec2").describe_security_groups(GroupIds=[_sg(f)])["SecurityGroups"][0], f.target_ports)


_POLICY = dict(MinimumPasswordLength=14, RequireSymbols=True, RequireNumbers=True, RequireUppercaseCharacters=True,
               RequireLowercaseCharacters=True, MaxPasswordAge=90, PasswordReusePrevention=24)


def _pw_apply(f, c):
    try:
        before = c("iam").get_account_password_policy()["PasswordPolicy"]
    except Exception:
        before = None
    c("iam").update_account_password_policy(**_POLICY)
    return {"summary": "Set a strong account password policy (14+ characters, mixed types, 90-day expiry).", "before": before}


def _pw_verify(f, c):
    try:
        return c("iam").get_account_password_policy()["PasswordPolicy"].get("MinimumPasswordLength", 0) >= 14
    except Exception:
        return False


def _config_apply(f, c):
    from attesta.actions import enable_config
    res = enable_config(c)
    return {"summary": "Turned on AWS Config recording for all supported resources.", "before": None, "bucket": res.get("bucket")}


def _config_verify(f, c):
    return any(r.get("recording") for r in c("config").describe_configuration_recorder_status().get("ConfigurationRecordersStatus", []))


REMEDIATORS = {
    "Config.1": dict(apply=_config_apply, verify=_config_verify, preview="Turn on AWS Config recording. This creates a private storage bucket for its records and costs a few dollars a month."),
    **{k: dict(apply=_s3_pab_apply, verify=_s3_pab_verify, preview="Block all public access on this bucket. Existing public links stop working.") for k in ("S3.2", "S3.3", "S3.8")},
    "S3.14": dict(apply=_ver_apply, verify=_ver_verify, preview="Turn on versioning so deleted or overwritten files can be recovered."),
    **{k: dict(apply=_sg_apply, verify=_sg_verify, preview="Remove firewall rules that allow remote-admin ports (SSH/RDP) from anywhere on the internet. Connections from the internet will stop.") for k in ("EC2.13", "EC2.18", "EC2.19", "EC2.53", "EC2.54")},
    "ATTESTA.EXT.OPEN_PORT": dict(apply=_ext_port_apply, verify=_ext_port_verify, preview="Close this port to the whole internet. Connections from the internet to it will stop."),
    "IAM.7": dict(apply=_pw_apply, verify=_pw_verify, preview="Require stronger account passwords. Existing users must follow it at next change."),
}


def supported(finding) -> bool:
    return finding.security_control in REMEDIATORS


def preview(finding) -> str | None:
    r = REMEDIATORS.get(finding.security_control)
    return r["preview"] if r else None


def apply(finding, clients) -> dict:
    return REMEDIATORS[finding.security_control]["apply"](finding, clients)


def verify(finding, clients) -> bool | None:
    r = REMEDIATORS.get(finding.security_control)
    return r["verify"](finding, clients) if r else None
