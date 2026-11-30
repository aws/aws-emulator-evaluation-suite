"""tgwc-security-group-ingress-cidrs-merge-into-one-permission."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "tgwc-security-group-ingress-cidrs-merge-into-one-permission"
GROUP = "security-group-rules"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two separately authorized CIDRs on the same protocol and port read back as ONE
    IpPermission holding both IpRanges, each keeping its description, while
    DescribeSecurityGroupRules still reports them as two per-rule entries.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-sg-")
    vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag)
    sg = ec2.create_security_group(GroupName=tag, Description="SecurityGroup for ElastiCache",
                                   VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}"))
    for cidr in ("10.137.0.0/24", "10.131.0.0/16"):
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 11211, "ToPort": 11211,
            "IpRanges": [{"CidrIp": cidr, "Description": "APP Cache ingress rule"}]}])

    g = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]
    perms = g["IpPermissions"]
    assert len(perms) == 1, f"two same-port grants should merge into one permission, got {perms!r}"
    p = perms[0]
    assert (p["IpProtocol"], p["FromPort"], p["ToPort"]) == ("tcp", 11211, 11211), f"{p!r}"
    ranges = sorted((r["CidrIp"], r.get("Description")) for r in p["IpRanges"])
    assert ranges == [("10.131.0.0/16", "APP Cache ingress rule"),
                      ("10.137.0.0/24", "APP Cache ingress rule")], f"IpRanges {p['IpRanges']!r}"
    egress = [(e["IpProtocol"], [r["CidrIp"] for r in e["IpRanges"]]) for e in g["IpPermissionsEgress"]]
    assert egress == [("-1", ["0.0.0.0/0"])], f"the default egress rule reads {egress!r}"

    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    ingress = sorted(r["CidrIpv4"] for r in rules if not r["IsEgress"])
    assert ingress == ["10.131.0.0/16", "10.137.0.0/24"], f"per-rule view of ingress: {rules!r}"
    assert sum(1 for r in rules if r["IsEgress"]) == 1, f"per-rule view of egress: {rules!r}"


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; raises if it never clears."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - inspected below, and re-raised unless retryable
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text or "was deleted" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                raise
            time.sleep(5)
    raise AssertionError(f"could not delete {what} within {budget_s}s: {last}")


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
