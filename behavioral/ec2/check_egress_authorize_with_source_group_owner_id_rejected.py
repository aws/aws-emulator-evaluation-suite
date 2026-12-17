"""egress-authorize-with-source-group-owner-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-authorize-with-source-group-owner-id-rejected"
GROUP = "security-group"
SERVICES = ["ec2"]

_PORT = 6379


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _delete_group(ec2, group_id: str) -> None:
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _revoke(ec2, group_id: str, permissions: list) -> None:
    try:
        ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=permissions)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidGroup.NotFound", "InvalidPermission.NotFound"):
            raise


def _egress_to(ec2, group_id: str, target_id: str) -> list:
    """Egress rules of ``group_id`` whose destination is the group ``target_id``."""
    rules = []
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            ref = rule.get("ReferencedGroupInfo") or {}
            if rule["IsEgress"] and ref.get("GroupId") == target_id:
                rules.append(rule)
    return rules


def _wait_for(read, done, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupEgress does not accept the SourceSecurityGroupOwnerId member: the
    request is refused as an unknown parameter even beside valid IpPermissions, and adds no rule.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    vpc_id = ctx.network().vpc_id

    # The referenced group is created first so that LIFO cleanup deletes the referencing one first.
    groups = {}
    for role in ("cache", "client"):
        name = ctx.unique_name(f"sim2real-egress-{role}-")
        group_id = ec2.create_security_group(
            GroupName=name,
            Description=f"sim2real egress owner-id {role}",
            VpcId=vpc_id,
            TagSpecifications=[
                {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
            ],
        )["GroupId"]
        ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g))
        assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), (
            f"CreateSecurityGroup returned a GroupId of length {len(group_id)} not shaped sg-<hex>"
        )
        groups[role] = group_id
    client_sg, cache_sg = groups["client"], groups["cache"]

    permissions = [
        {
            "IpProtocol": "tcp",
            "FromPort": _PORT,
            "ToPort": _PORT,
            "UserIdGroupPairs": [{"GroupId": cache_sg, "UserId": ctx.account}],
        }
    ]

    got = _refusal(
        lambda: ec2.authorize_security_group_egress(
            GroupId=client_sg, SourceSecurityGroupOwnerId=ctx.account, IpPermissions=permissions
        )
    )
    expected = ("UnknownParameter", "The parameter SourceSecurityGroupOwnerId is not recognized")
    assert got == expected, f"egress with SourceSecurityGroupOwnerId answered {got!r}, expected {expected!r}"

    assert _egress_to(ec2, client_sg, cache_sg) == [], (
        "the refused request still left an egress rule to the referenced group"
    )

    added = ec2.authorize_security_group_egress(GroupId=client_sg, IpPermissions=permissions)
    ctx.on_cleanup(lambda: _revoke(ec2, client_sg, permissions))
    assert added["Return"] is True, f"the same permissions without the member were refused: {added!r}"
    added_ids = {r["SecurityGroupRuleId"] for r in added["SecurityGroupRules"]}
    assert len(added_ids) == 1, f"expected one rule id from the accepted request, got {len(added_ids)}"
    assert all(re.fullmatch(r"sgr-[0-9a-f]{8,17}", r) for r in added_ids), (
        "the accepted request returned a SecurityGroupRuleId not shaped sgr-<hex>"
    )

    rules = _wait_for(lambda: _egress_to(ec2, client_sg, cache_sg), lambda r: len(r) == 1)
    rule = rules[0]
    assert rule["SecurityGroupRuleId"] in added_ids, "the listed rule is not the one the request returned"
    assert (rule["IpProtocol"], rule["FromPort"], rule["ToPort"]) == ("tcp", _PORT, _PORT), (
        f"listed rule carries {(rule['IpProtocol'], rule['FromPort'], rule['ToPort'])!r}, "
        f"expected ('tcp', {_PORT}, {_PORT})"
    )
    owner = rule["ReferencedGroupInfo"].get("UserId")
    assert owner == ctx.account, "the referenced group's owner is not the caller's account"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
