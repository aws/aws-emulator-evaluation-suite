"""authorize-egress-top-level-to-port-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-egress-top-level-to-port-rejected"
GROUP = "security-group-egress"
SERVICES = ["ec2"]

_DEST = "198.51.100.0/24"
_PERMISSION = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": _DEST}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an acceptance raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _egress_443(ec2, group_id: str) -> list:
    """The group's outbound tcp/443 rules to the documentation range."""
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    return [
        r for page in pages for r in page["SecurityGroupRules"]
        if r["IsEgress"] and r["IpProtocol"] == "tcp" and r.get("FromPort") == 443
        and r.get("CidrIpv4") == _DEST
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupEgress does not accept the top-level ToPort member, alone or beside
    valid IpPermissions, and adds no rule; the same permission sent only as IpPermissions is added.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-egress-top-"),
        Description="sim2real outbound members",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    assert group_id.startswith("sg-"), f"security group id has the wrong shape: {group_id!r}"

    unknown = ("UnknownParameter", "The parameter ToPort is not recognized")
    alone = _refusal(lambda: ec2.authorize_security_group_egress(GroupId=group_id, ToPort=443))
    assert alone == unknown, f"top-level ToPort alone: expected {unknown!r}, got {alone!r}"

    beside = _refusal(
        lambda: ec2.authorize_security_group_egress(
            GroupId=group_id, ToPort=443, IpPermissions=[_PERMISSION]
        )
    )
    assert beside == unknown, f"ToPort beside IpPermissions: expected {unknown!r}, got {beside!r}"
    refused_rules = _egress_443(ec2, group_id)
    assert refused_rules == [], (
        f"a refused request still added outbound tcp/443 rules: {refused_rules!r}"
    )

    added = ec2.authorize_security_group_egress(GroupId=group_id, IpPermissions=[_PERMISSION])
    assert added["Return"] is True, f"IpPermissions-only request answered Return={added['Return']!r}"
    returned = [(r["IsEgress"], r["FromPort"], r["ToPort"], r["CidrIpv4"])
                for r in added["SecurityGroupRules"]]
    assert returned == [(True, 443, 443, _DEST)], f"returned rules: {returned!r}"

    deadline = time.monotonic() + 60
    while True:
        rules = _egress_443(ec2, group_id)
        if rules:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the added outbound tcp/443 rule never read back in 60 s")
        time.sleep(2)
    ids = [r["SecurityGroupRuleId"] for r in rules]
    want = [added["SecurityGroupRules"][0]["SecurityGroupRuleId"]]
    assert ids == want, f"outbound tcp/443 rules read back {ids!r}, expected exactly {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
