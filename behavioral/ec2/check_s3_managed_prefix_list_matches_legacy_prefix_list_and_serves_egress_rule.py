"""s3-managed-prefix-list-matches-legacy-prefix-list-and-serves-egress-rule."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-managed-prefix-list-matches-legacy-prefix-list-and-serves-egress-rule"
GROUP = "prefix-lists"
SERVICES = ["ec2"]

_PL_ID = re.compile(r"^pl-[0-9a-f]{8,17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_RULE_ID = re.compile(r"^sgr-[0-9a-f]{8,17}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                             {"Key": "sim2real", "Value": CHECK}]}]


def _egress_rules(ec2, group_id: str) -> list:
    rules = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        rules.extend(r for r in page["SecurityGroupRules"] if r["IsEgress"])
    return rules


def _poll(read, done, what: str, ctx, floor_s: float = 60.0):
    left = ctx.time_left()
    deadline = time.monotonic() + max(floor_s, (left - 30) if left else floor_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The S3 AWS-managed prefix list is one list owned by AWS whose id is the legacy prefix
    list id for the same name, and an own group's tcp 443 egress rule to it reads back by that id.
    """
    ec2 = ctx.client("ec2")
    pl_name = f"com.amazonaws.{ctx.region}.s3"

    managed = []
    for page in ec2.get_paginator("describe_managed_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": [pl_name]}]
    ):
        managed.extend(page["PrefixLists"])
    assert len(managed) == 1, f"expected one managed prefix list named {pl_name!r}, got {managed!r}"
    pl = managed[0]
    pl_id = pl["PrefixListId"]
    assert _PL_ID.match(pl_id), f"PrefixListId {pl_id!r} is not a pl- id"
    assert pl["PrefixListName"] == pl_name, f"PrefixListName was {pl['PrefixListName']!r}"
    assert pl["OwnerId"] == "AWS", f"the S3 prefix list should be owned by 'AWS', got {pl['OwnerId']!r}"
    assert pl["AddressFamily"] == "IPv4", f"AddressFamily was {pl.get('AddressFamily')!r}"

    legacy = []
    for page in ec2.get_paginator("describe_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": [pl_name]}]
    ):
        legacy.extend(page["PrefixLists"])
    assert len(legacy) == 1, f"DescribePrefixLists returned {legacy!r} for {pl_name!r}"
    assert legacy[0]["PrefixListId"] == pl_id, (
        f"DescribePrefixLists id {legacy[0]['PrefixListId']!r} differs from the managed list's"
    )
    assert legacy[0]["PrefixListName"] == pl_name, f"legacy name was {legacy[0]['PrefixListName']!r}"
    assert legacy[0]["Cidrs"], f"the legacy S3 prefix list carries no CIDRs: {legacy[0]!r}"

    vpc_name = ctx.unique_name("sim2real-pl-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=_tag_spec("vpc", vpc_name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"VpcId {vpc_id!r} is not a vpc- id"

    sg_name = ctx.unique_name("sim2real-pl-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real prefix list egress", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", sg_name),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert _SG_ID.match(sg_id), f"GroupId {sg_id!r} is not an sg- id"

    resp = ec2.authorize_security_group_egress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "PrefixListIds": [{"PrefixListId": pl_id}]}],
    )
    assert resp["Return"] is True, f"AuthorizeSecurityGroupEgress returned {resp.get('Return')!r}"
    created = resp["SecurityGroupRules"]
    assert len(created) == 1, f"expected one created rule, got {created!r}"
    rule_id = created[0]["SecurityGroupRuleId"]
    assert _RULE_ID.match(rule_id), f"SecurityGroupRuleId {rule_id!r} is not an sgr- id"
    assert created[0]["PrefixListId"] == pl_id, f"created rule names {created[0].get('PrefixListId')!r}"

    rules = _poll(lambda: _egress_rules(ec2, sg_id),
                  lambda rs: any(r["SecurityGroupRuleId"] == rule_id for r in rs),
                  "the prefix-list egress rule to list", ctx)
    rule = next(r for r in rules if r["SecurityGroupRuleId"] == rule_id)
    got = (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule.get("PrefixListId"),
           rule["GroupId"])
    assert got == ("tcp", 443, 443, pl_id, sg_id), f"the egress rule read back as {got!r}"
    assert "CidrIpv4" not in rule and "CidrIpv6" not in rule, (
        f"a prefix-list rule carries a CIDR peer as well: {rule!r}"
    )

    group = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    by_pl = [p for p in group["IpPermissionsEgress"]
             if [x["PrefixListId"] for x in p.get("PrefixListIds", [])] == [pl_id]]
    assert len(by_pl) == 1 and (by_pl[0]["FromPort"], by_pl[0]["ToPort"]) == (443, 443), (
        f"DescribeSecurityGroups egress permissions for the prefix list were {by_pl!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
