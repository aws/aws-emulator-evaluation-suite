"""modify-security-group-rule-under-another-group-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-security-group-rule-under-another-group-id-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.62.0.0/16"
_PEER = "10.62.9.0/24"


def _refusal_of(call) -> tuple[str, str]:
    """Return the (code, message) of the refusal; a call that goes through raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _deleting(undo, *gone_codes: str):
    """Cleanup wrapper: the named not-found codes mean done, anything else propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _tagging(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _new_vpc(ctx, ec2, **request) -> str:
    """CreateVpc, waiting a bounded time while VPCs of concurrent runs fill the Region's VPC quota."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 120)))
    while True:
        try:
            return ec2.create_vpc(**request)["Vpc"]["VpcId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "VpcLimitExceeded" or time.monotonic() > deadline:
                raise
        time.sleep(2)

def _rule(ec2, rule_id: str) -> dict:
    found = ec2.describe_security_group_rules(SecurityGroupRuleIds=[rule_id])["SecurityGroupRules"]
    assert len(found) == 1, f"describing one rule id returned {len(found)} rules"
    return found[0]


def _await_port(ctx, ec2, rule_id: str, port: int) -> dict:
    """Read the rule until it shows ``port`` or the bounded wait ends; the caller asserts."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        rule = _rule(ec2, rule_id)
        if rule["FromPort"] == port or time.monotonic() > deadline:
            return rule
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule id named under a GroupId other than its own group is refused as unknown for that group
    and stays unchanged, while the identical update under its own GroupId is applied.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgrown-")

    vpc_id = _new_vpc(ctx, ec2, CidrBlock=_VPC_CIDR, TagSpecifications=_tagging("vpc", name))
    ctx.on_cleanup(_deleting(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the VPC id {vpc_id!r}"
    owner = ec2.create_security_group(
        GroupName=f"{name}-own", Description="sim2real rule holder", VpcId=vpc_id,
        TagSpecifications=_tagging("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_deleting(lambda g=owner: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", owner), f"CreateSecurityGroup returned the group id {owner!r}"
    other = ec2.create_security_group(
        GroupName=f"{name}-other", Description="sim2real unrelated group", VpcId=vpc_id,
        TagSpecifications=_tagging("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_deleting(lambda g=other: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", other), f"CreateSecurityGroup returned the group id {other!r}"
    assert owner != other, "the two new security groups were issued the same group id"

    rule_id = ec2.authorize_security_group_ingress(
        GroupId=owner,
        IpPermissions=[{"IpProtocol": "udp", "FromPort": 5353, "ToPort": 5353, "IpRanges": [{"CidrIp": _PEER}]}],
    )["SecurityGroupRules"][0]["SecurityGroupRuleId"]
    assert re.fullmatch(r"sgr-[0-9a-f]+", rule_id), f"AuthorizeSecurityGroupIngress returned the rule id {rule_id!r}"
    start = _await_port(ctx, ec2, rule_id, 5353)
    assert (start["GroupId"], start["FromPort"]) == (owner, 5353), (
        f"the new rule read back in group-match={start['GroupId'] == owner} with port {start['FromPort']!r}"
    )

    update = [{
        "SecurityGroupRuleId": rule_id,
        "SecurityGroupRule": {"IpProtocol": "udp", "FromPort": 5354, "ToPort": 5354, "CidrIpv4": _PEER},
    }]
    got = _refusal_of(lambda: ec2.modify_security_group_rules(GroupId=other, SecurityGroupRules=update))
    expected = (
        "InvalidSecurityGroupRuleId.NotFound",
        f"The security group rule ID '{rule_id}' does not exist",
    )
    assert got == expected, f"naming the rule under an unrelated group was refused with {got!r}"
    held = _rule(ec2, rule_id)
    assert (held["GroupId"], held["FromPort"], held["ToPort"]) == (owner, 5353, 5353), (
        f"the refused update moved the rule to ports {held['FromPort']!r}-{held['ToPort']!r}"
    )
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [other]}]
    )
    stray = [r for page in pages for r in page["SecurityGroupRules"] if not r["IsEgress"]]
    assert stray == [], f"the refused update left {len(stray)} inbound rule(s) on the unrelated group"

    answer = ec2.modify_security_group_rules(GroupId=owner, SecurityGroupRules=update)
    assert answer["Return"] is True, f"the update under the rule's own group answered {answer.get('Return')!r}"
    applied = _await_port(ctx, ec2, rule_id, 5354)
    assert (applied["GroupId"], applied["FromPort"], applied["ToPort"]) == (owner, 5354, 5354), (
        f"under its own group the update read back as ports {applied['FromPort']!r}-{applied['ToPort']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
