"""authorize-ingress-icmpv6-without-ports-stored-as-all-types-and-codes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-ingress-icmpv6-without-ports-stored-as-all-types-and-codes"
GROUP = "security-groups"
SERVICES = ["ec2"]

_TAGS = [{"Key": "sim2real", "Value": "sg-icmpv6-ports"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rules_by_id(ec2, rule_ids: list) -> dict:
    out = {}
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        SecurityGroupRuleIds=rule_ids
    ):
        for r in page["SecurityGroupRules"]:
            out[r["SecurityGroupRuleId"]] = (r["IpProtocol"], r["FromPort"], r["ToPort"])
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An icmpv6 ingress rule sent without a port range is stored as all types and codes, FromPort
    and ToPort -1, while an icmpv6 rule naming type 128 code 0 keeps exactly that pair.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.21.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VpcId has an unexpected shape: {vpc_id!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sgicmp6-"),
        Description="sim2real icmpv6 port defaults",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"GroupId has an unexpected shape: {group_id!r}"
    source = [{"GroupId": group_id}]

    open_rule = ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[{"IpProtocol": "icmpv6", "UserIdGroupPairs": source}]
    )["SecurityGroupRules"]
    assert len(open_rule) == 1, f"expected one rule from the port-less authorize, got {open_rule!r}"
    open_shape = (open_rule[0]["IpProtocol"], open_rule[0]["FromPort"], open_rule[0]["ToPort"])
    assert open_shape == ("icmpv6", -1, -1), (
        f"a port-less icmpv6 rule came back as {open_shape!r}, expected all types and codes"
    )

    echo_rule = ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "icmpv6", "FromPort": 128, "ToPort": 0,
                        "UserIdGroupPairs": source}],
    )["SecurityGroupRules"]
    assert len(echo_rule) == 1, f"expected one rule from the type 128 authorize, got {echo_rule!r}"
    echo_shape = (echo_rule[0]["IpProtocol"], echo_rule[0]["FromPort"], echo_rule[0]["ToPort"])
    assert echo_shape == ("icmpv6", 128, 0), f"the type 128 code 0 rule came back as {echo_shape!r}"

    ids = [open_rule[0]["SecurityGroupRuleId"], echo_rule[0]["SecurityGroupRuleId"]]
    for rule_id in ids:
        assert re.fullmatch(r"sgr-[0-9a-f]{17}", rule_id), (
            f"SecurityGroupRuleId has an unexpected shape: {rule_id!r}"
        )
    assert ids[0] != ids[1], f"both authorizes returned the same rule id {ids[0]!r}"
    expected = {ids[0]: ("icmpv6", -1, -1), ids[1]: ("icmpv6", 128, 0)}
    deadline = time.monotonic() + 60
    while True:
        stored = _rules_by_id(ec2, ids)
        if stored == expected:
            break
        assert time.monotonic() < deadline, f"DescribeSecurityGroupRules holds {stored!r}"
        time.sleep(2)

    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]["IpPermissions"]
    seen = sorted((p["IpProtocol"], p["FromPort"], p["ToPort"]) for p in perms)
    assert seen == [("icmpv6", -1, -1), ("icmpv6", 128, 0)], (
        f"DescribeSecurityGroups lists ingress permissions {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
