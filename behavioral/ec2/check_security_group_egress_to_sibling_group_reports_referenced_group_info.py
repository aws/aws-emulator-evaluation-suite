"""security-group-egress-to-sibling-group-reports-referenced-group-info."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-egress-to-sibling-group-reports-referenced-group-info"
GROUP = "security-group-rules"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _await(read, done, *, what: str, budget_s: float = 60.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An outbound rule naming a sibling group comes back as a rule whose ReferencedGroupInfo carries
    that group's id and the owning account, and every read of the group shows the same destination.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgref-")

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    source_id = ec2.create_security_group(
        GroupName=f"{name}-src", Description="sim2real outbound rule owner", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", f"{name}-src"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=source_id),
                             "InvalidGroup.NotFound"))
    target_id = ec2.create_security_group(
        GroupName=f"{name}-dst", Description="sim2real outbound destination", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", f"{name}-dst"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=target_id),
                             "InvalidGroup.NotFound"))

    resp = ec2.authorize_security_group_egress(GroupId=source_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
        "UserIdGroupPairs": [{"GroupId": target_id, "Description": "to-database-tier"}],
    }])
    assert resp.get("Return") is True, f"AuthorizeSecurityGroupEgress Return was {resp.get('Return')!r}"
    rules = resp["SecurityGroupRules"]
    assert len(rules) == 1, f"one group pair should yield one rule, got {len(rules)}: {rules!r}"
    rule = rules[0]
    rule_id = rule["SecurityGroupRuleId"]
    assert rule_id.startswith("sgr-"), f"rule id should be sgr-..., got shape {rule_id[:4]!r}"
    assert rule["IsEgress"] is True, f"IsEgress on an outbound rule was {rule['IsEgress']!r}"
    assert rule["GroupId"] == source_id, "the rule's GroupId is not the group the rule was added to"
    assert rule["ReferencedGroupInfo"] == {"GroupId": target_id, "UserId": ctx.account}, (
        f"ReferencedGroupInfo should name the destination group and this account, got keys "
        f"{sorted(rule['ReferencedGroupInfo'])!r}, group match "
        f"{rule['ReferencedGroupInfo'].get('GroupId') == target_id}, account match "
        f"{rule['ReferencedGroupInfo'].get('UserId') == ctx.account}"
    )
    for absent in ("CidrIpv4", "CidrIpv6", "PrefixListId"):
        assert absent not in rule, f"a group-referenced rule also carried {absent}={rule[absent]!r}"
    assert (rule["IpProtocol"], rule["FromPort"], rule["ToPort"]) == ("tcp", 5432, 5432), (
        f"protocol/ports echoed as {(rule['IpProtocol'], rule['FromPort'], rule['ToPort'])!r}"
    )
    assert rule["Description"] == "to-database-tier", f"description was {rule.get('Description')!r}"

    listed = _await(
        lambda: ec2.describe_security_group_rules(SecurityGroupRuleIds=[rule_id])["SecurityGroupRules"],
        lambda r: len(r) == 1,
        what="the new rule listed by id",
    )[0]
    assert listed["ReferencedGroupInfo"] == {"GroupId": target_id, "UserId": ctx.account}, (
        "DescribeSecurityGroupRules reports a different referenced group or owner than the authorize "
        f"response; keys {sorted(listed.get('ReferencedGroupInfo', {}))!r}"
    )
    assert listed["IsEgress"] is True and listed["GroupId"] == source_id, (
        f"listed rule direction/owner: IsEgress={listed['IsEgress']!r}, same group "
        f"{listed['GroupId'] == source_id}"
    )

    group = ec2.describe_security_groups(GroupIds=[source_id])["SecurityGroups"][0]
    to_target = [p for p in group["IpPermissionsEgress"]
                 if any(g["GroupId"] == target_id for g in p["UserIdGroupPairs"])]
    assert len(to_target) == 1, f"expected one outbound permission to the sibling, got {to_target!r}"
    pair = to_target[0]["UserIdGroupPairs"]
    assert pair == [{"Description": "to-database-tier", "GroupId": target_id, "UserId": ctx.account}], (
        f"the outbound permission's group pair is {len(pair)} entr(ies) with keys "
        f"{[sorted(p) for p in pair]!r}"
    )
    assert to_target[0]["IpRanges"] == [] and to_target[0]["PrefixListIds"] == [], (
        f"the group-referenced permission also lists addresses: {to_target[0]!r}"
    )

    sibling = ec2.describe_security_groups(GroupIds=[target_id])["SecurityGroups"][0]
    sibling_refs = [p for p in sibling["IpPermissions"] + sibling["IpPermissionsEgress"]
                    if any(g["GroupId"] == source_id for g in p["UserIdGroupPairs"])]
    assert sibling_refs == [], f"the referenced group gained a mirror rule: {sibling_refs!r}"

    ec2.revoke_security_group_egress(GroupId=source_id, SecurityGroupRuleIds=[rule_id])
    gone = _await(
        lambda: ec2.describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [source_id]}])["SecurityGroupRules"],
        lambda r: all(x["SecurityGroupRuleId"] != rule_id for x in r),
        what="the revoked rule leaving the group",
    )
    assert all(r.get("ReferencedGroupInfo", {}).get("GroupId") != target_id for r in gone), (
        f"a rule still references the sibling after the revoke: {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
