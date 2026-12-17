"""security-group-default-egress-revoke-by-top-level-cidr-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-default-egress-revoke-by-top-level-cidr-rejected"
GROUP = "security-group"
SERVICES = ["ec2"]

#: A new VPC group's egress as (protocol, from, to, IPv4, IPv6, groups, prefix lists).
_ALL_EGRESS = [("-1", None, None, ("0.0.0.0/0",), (), (), ())]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the revoke was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, want, what, ctx):
    """Poll ``read()`` until it equals ``want``; raise with the last value when time runs out."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 900.0) - 60))
    got = read()
    while got != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)
        got = read()
    return got


def _egress(ec2, group_id):
    """The group's IpPermissionsEgress from DescribeSecurityGroups, one tuple per permission."""
    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissionsEgress"]
    return [
        (p["IpProtocol"], p.get("FromPort"), p.get("ToPort"),
         tuple(r["CidrIp"] for r in p["IpRanges"]), tuple(r["CidrIpv6"] for r in p["Ipv6Ranges"]),
         tuple(g["GroupId"] for g in p["UserIdGroupPairs"]),
         tuple(x["PrefixListId"] for x in p["PrefixListIds"]))
        for p in perms
    ]


def _rule_ids(ec2, group_id):
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    return sorted(r["SecurityGroupRuleId"] for p in pages for r in p["SecurityGroupRules"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Revoking a new group's allow-all egress through the unsupported top-level IpProtocol -1,
    ports 0/0 and CidrIp 0.0.0.0/0 is UnknownParameter and keeps the rule; the same values
    inside IpPermissions revoke that very rule and leave IpPermissionsEgress empty.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.177.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"CreateVpc returned an id shaped {vpc_id!r}"
    _until(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"], "available",
           "the new VPC's state", ctx)

    groups = []
    for role in ("target", "bystander"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-egress-{role}-"),
            Description="egress revoke request forms", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        assert re.fullmatch(r"sg-[0-9a-f]{17}", gid), f"CreateSecurityGroup returned {gid!r}"
        groups.append(gid)
    target, bystander = groups

    _until(lambda: _egress(ec2, target), _ALL_EGRESS, "a new group's egress rules", ctx)
    rules = _rule_ids(ec2, target)
    assert len(rules) == 1 and re.fullmatch(r"sgr-[0-9a-f]{17}", rules[0]), (
        f"a new group must hold one egress rule with an sgr- id, got {rules!r}"
    )

    got = _refusal(lambda: ec2.revoke_security_group_egress(
        GroupId=target, IpProtocol="-1", FromPort=0, ToPort=0, CidrIp="0.0.0.0/0"))
    assert got == ("UnknownParameter", "The parameter CidrIp is not recognized"), (
        f"the top-level revoke form must be refused as an unknown CidrIp, got {got!r}"
    )
    assert _egress(ec2, target) == _ALL_EGRESS, (
        f"the refused revoke must leave the allow-all egress rule, got {_egress(ec2, target)!r}"
    )
    assert _rule_ids(ec2, target) == rules, (
        f"the refused revoke must keep rule id {rules!r}, got {_rule_ids(ec2, target)!r}"
    )

    # The legal neighbour: the same protocol, ports and CIDR as an IP permission set.
    out = ec2.revoke_security_group_egress(GroupId=target, IpPermissions=[{
        "IpProtocol": "-1", "FromPort": 0, "ToPort": 0, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    assert out.get("Return") is True, f"the IpPermissions revoke must Return true, got {out!r}"
    assert "UnknownIpPermissions" not in out or out["UnknownIpPermissions"] == [], (
        f"the IpPermissions revoke must match the rule, unknown {out['UnknownIpPermissions']!r}"
    )
    revoked = [r["SecurityGroupRuleId"] for r in out["RevokedSecurityGroupRules"]]
    assert revoked == rules, f"the revoke must remove rule {rules!r}, it reported {revoked!r}"

    _until(lambda: _egress(ec2, target), [], "IpPermissionsEgress after the revoke", ctx)
    assert _rule_ids(ec2, target) == [], (
        f"no rule may remain after the revoke, got {_rule_ids(ec2, target)!r}"
    )
    assert _egress(ec2, bystander) == _ALL_EGRESS, (
        f"a group no revoke named keeps its egress rule, got {_egress(ec2, bystander)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
