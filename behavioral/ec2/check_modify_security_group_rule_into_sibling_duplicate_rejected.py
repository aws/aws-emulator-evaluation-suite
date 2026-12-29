"""modify-security-group-rule-into-sibling-duplicate-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-security-group-rule-into-sibling-duplicate-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.61.0.0/16"
_SOURCE = "10.61.4.0/24"


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises, quoting its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the modification was expected to be refused but returned {answer!r}")


def _unless_missing(undo, *missing: str):
    """A teardown that treats only the resource's not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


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

def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]


def _inbound(ec2, group_id: str) -> dict[str, dict]:
    """Every inbound rule of ``group_id`` keyed by rule id, read through DescribeSecurityGroupRules."""
    found: dict[str, dict] = {}
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"]:
                found[rule["SecurityGroupRuleId"]] = rule
    return found


def _terms(ec2, group_id: str) -> dict[str, tuple]:
    """Each inbound rule's (IpProtocol, FromPort, ToPort, CidrIpv4), keyed by rule id."""
    return {
        rid: (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule.get("CidrIpv4"))
        for rid, rule in _inbound(ec2, group_id).items()
    }


def _ports_once_settled(ctx, ec2, group_id: str, want: dict[str, int]) -> dict[str, int]:
    """Poll the inbound rules until each rule id in ``want`` reads its expected FromPort."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        ports = {rid: rule["FromPort"] for rid, rule in _inbound(ec2, group_id).items()}
        if all(ports.get(rid) == port for rid, port in want.items()):
            return ports
        if time.monotonic() > deadline:
            return ports
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Rewriting one inbound rule into an exact copy of a sibling rule is refused as a duplicate and
    leaves both rules as they were; the same rule rewritten to a free port keeps its rule id.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgrdup-")

    vpc_id = _new_vpc(ctx, ec2, CidrBlock=_VPC_CIDR, TagSpecifications=_labels("vpc", name))
    ctx.on_cleanup(_unless_missing(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the VPC id {vpc_id!r}"
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real duplicate rule rewrite", VpcId=vpc_id,
        TagSpecifications=_labels("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_unless_missing(lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned the group id {group_id!r}"

    granted = ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": _SOURCE}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": _SOURCE}]},
        ],
    )["SecurityGroupRules"]
    by_port = {rule["FromPort"]: rule["SecurityGroupRuleId"] for rule in granted}
    assert sorted(by_port) == [80, 443], f"AuthorizeSecurityGroupIngress returned rules for ports {sorted(by_port)!r}"
    web, tls = by_port[80], by_port[443]
    for rid in (web, tls):
        assert re.fullmatch(r"sgr-[0-9a-f]+", rid), f"AuthorizeSecurityGroupIngress returned the rule id {rid!r}"
    assert web != tls, "the two new inbound rules were issued the same rule id"
    before = _ports_once_settled(ctx, ec2, group_id, {web: 80, tls: 443})
    assert before == {web: 80, tls: 443}, f"the two new inbound rules read back as {before!r}"
    original = _terms(ec2, group_id)
    assert original == {web: ("tcp", 80, 80, _SOURCE), tls: ("tcp", 443, 443, _SOURCE)}, (
        f"the two new inbound rules read back as {original!r}"
    )

    got = _refused(
        lambda: ec2.modify_security_group_rules(
            GroupId=group_id,
            SecurityGroupRules=[{
                "SecurityGroupRuleId": tls,
                "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "CidrIpv4": _SOURCE},
            }],
        )
    )
    expected = (
        "InvalidPermission.Duplicate",
        f"the specified rule \"peer: {_SOURCE}, TCP, from port: 80, to port: 80, ALLOW\" already exists",
    )
    assert got == expected, f"rewriting a rule into its sibling's exact copy was refused with {got!r}"

    after = _terms(ec2, group_id)
    assert after == original, f"the refused rewrite left the inbound rules as {after!r}, not {original!r}"

    answer = ec2.modify_security_group_rules(
        GroupId=group_id,
        SecurityGroupRules=[{
            "SecurityGroupRuleId": tls,
            "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "CidrIpv4": _SOURCE},
        }],
    )
    assert answer["Return"] is True, f"rewriting the rule to a free port answered Return={answer.get('Return')!r}"
    moved = _ports_once_settled(ctx, ec2, group_id, {web: 80, tls: 8443})
    assert moved == {web: 80, tls: 8443}, (
        f"after the accepted rewrite the inbound rules read {moved!r}; the rule id must carry the new port"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
