"""modify-security-group-rule-to-reference-a-group-in-another-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-security-group-rule-to-reference-a-group-in-another-vpc-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_HOME_CIDR = "10.63.0.0/16"
_AWAY_CIDR = "10.64.0.0/16"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused ``call``; acceptance raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the rewrite should have been refused, it returned {answer!r}")


def _drop(undo, *absent: str):
    """Teardown for one resource: its own not-found codes pass, any other failure raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return run_undo


def _marked(kind: str, name: str) -> list[dict]:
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

def _network(ctx, ec2, cidr: str, name: str) -> str:
    vpc_id = _new_vpc(ctx, ec2, CidrBlock=cidr, TagSpecifications=_marked("vpc", name))
    ctx.on_cleanup(_drop(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned the VPC id {vpc_id!r}"
    return vpc_id


def _group_in(ctx, ec2, vpc_id: str, name: str) -> str:
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real cross-network reference", VpcId=vpc_id,
        TagSpecifications=_marked("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_drop(lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), f"CreateSecurityGroup returned the group id {group_id!r}"
    return group_id


def _source_of(ec2, rule_id: str) -> tuple:
    rule = ec2.describe_security_group_rules(SecurityGroupRuleIds=[rule_id])["SecurityGroupRules"]
    assert len(rule) == 1, f"describing one rule id returned {len(rule)} rules"
    return rule[0].get("CidrIpv4"), rule[0].get("ReferencedGroupInfo", {}).get("GroupId")


def _until_source(ctx, ec2, rule_id: str, want: tuple) -> tuple:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        seen = _source_of(ec2, rule_id)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Repointing a group-reference rule at a security group of an unpeered VPC is refused and keeps
    the old reference; repointing it at another group of its own VPC moves the same rule id there.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgrvpc-")

    home = _network(ctx, ec2, _HOME_CIDR, name)
    away = _network(ctx, ec2, _AWAY_CIDR, name)
    origin = _group_in(ctx, ec2, home, f"{name}-origin")
    neighbour = _group_in(ctx, ec2, home, f"{name}-near")
    stranger = _group_in(ctx, ec2, away, f"{name}-far")
    target = _group_in(ctx, ec2, home, f"{name}-target")
    assert home != away, "the two new VPCs were issued the same VPC id"
    assert len({origin, neighbour, stranger, target}) == 4, "the four new security groups do not have distinct ids"

    rule_id = ec2.authorize_security_group_ingress(
        GroupId=target,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": origin}],
        }],
    )["SecurityGroupRules"][0]["SecurityGroupRuleId"]
    assert re.fullmatch(r"sgr-[0-9a-f]+", rule_id), f"AuthorizeSecurityGroupIngress returned the rule id {rule_id!r}"
    first = _until_source(ctx, ec2, rule_id, (None, origin))
    assert first == (None, origin), (
        f"the new rule reads cidr={first[0]!r}, references-its-origin-group={first[1] == origin}"
    )

    def rewrite(group_ref: str):
        return ec2.modify_security_group_rules(
            GroupId=target,
            SecurityGroupRules=[{
                "SecurityGroupRuleId": rule_id,
                "SecurityGroupRule": {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "ReferencedGroupId": group_ref},
            }],
        )

    code, message = _refusal(lambda: rewrite(stranger))
    assert code == "InvalidGroup.NotFound", f"referencing a group of an unpeered VPC was refused with {code!r}"
    assert message == "You have specified two resources that belong to different networks.", (
        f"the cross-network refusal carried the message {message!r}"
    )
    kept = _source_of(ec2, rule_id)
    assert kept == (None, origin), (
        f"after the refused rewrite the rule reads cidr={kept[0]!r}, still-references-origin={kept[1] == origin}"
    )

    answer = rewrite(neighbour)
    assert answer["Return"] is True, f"referencing a group of the same VPC answered {answer.get('Return')!r}"
    now = _until_source(ctx, ec2, rule_id, (None, neighbour))
    assert now == (None, neighbour), (
        f"the accepted rewrite reads cidr={now[0]!r}, references-the-neighbour={now[1] == neighbour}"
    )
    perms = ec2.describe_security_groups(GroupIds=[target])["SecurityGroups"][0]["IpPermissions"]
    pairs = [(p.get("FromPort"), [g["GroupId"] for g in p["UserIdGroupPairs"]], p["IpRanges"]) for p in perms]
    assert pairs == [(5432, [neighbour], [])], (
        f"DescribeSecurityGroups shows {len(pairs)} permission(s): ports and sources {pairs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
