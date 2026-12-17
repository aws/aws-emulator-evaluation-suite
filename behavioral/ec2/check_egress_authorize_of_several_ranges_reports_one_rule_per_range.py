"""egress-authorize-of-several-ranges-reports-one-rule-per-range."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-authorize-of-several-ranges-reports-one-rule-per-range"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_VPC_ID = re.compile(r"vpc-[0-9a-f]{17}")
_GROUP_ID = re.compile(r"sg-[0-9a-f]{17}")
_RULE_ID = re.compile(r"sgr-[0-9a-f]{17}")
_WEB_A = "198.51.100.0/24"
_WEB_B = "203.0.113.0/24"
_DNS = "192.0.2.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{
        "ResourceType": resource_type,
        "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}],
    }]


def _egress_rules(ec2, group_id: str) -> dict:
    """Every egress rule of ``group_id`` keyed by its rule id, across all pages."""
    found = {}
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if rule["IsEgress"]:
                found[rule["SecurityGroupRuleId"]] = rule
    return found


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok(value)`` holds; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _shape(rule: dict) -> tuple:
    return (rule["IpProtocol"], rule["FromPort"], rule["ToPort"], rule.get("CidrIpv4"),
            rule.get("Description"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One AuthorizeSecurityGroupEgress naming two permissions over three ranges answers one egress
    rule per range, each with its own id, and revoking one id removes only that range.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-egress-fanout-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.fullmatch(vpc_id), f"vpc id {vpc_id!r} is not vpc- and 17 hex digits"

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real egress fan-out", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert _GROUP_ID.fullmatch(group_id), f"group id {group_id!r} is not sg- and 17 hex digits"

    # The group starts with its implicit allow-all egress rule; the authorize must not echo it.
    implicit = _until(lambda: _egress_rules(ec2, group_id), lambda r: len(r) == 1,
                      "the new group's single implicit egress rule")
    implicit_id = next(iter(implicit))
    assert _RULE_ID.fullmatch(implicit_id), (
        f"implicit rule id {implicit_id!r} is not sgr- and 17 hex digits"
    )

    added = ec2.authorize_security_group_egress(
        GroupId=group_id,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": _WEB_A, "Description": "web-a"},
                          {"CidrIp": _WEB_B, "Description": "web-b"}]},
            {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53,
             "IpRanges": [{"CidrIp": _DNS, "Description": "dns"}]},
        ],
        TagSpecifications=_tag_spec("security-group-rule", name),
    )
    assert added.get("Return") is True, f"the authorize must answer Return true, got {added!r}"
    echoed = added["SecurityGroupRules"]
    assert len(echoed) == 3, f"three ranges must answer three rules, got {len(echoed)}: {echoed!r}"
    for rule in echoed:
        assert _RULE_ID.fullmatch(rule["SecurityGroupRuleId"]), (
            f"rule id {rule['SecurityGroupRuleId']!r} is not of the form sgr- and 17 hex digits"
        )
        assert rule["GroupId"] == group_id, f"rule GroupId {rule['GroupId']!r}, expected the group"
        assert rule["GroupOwnerId"] == ctx.account, (
            f"rule GroupOwnerId {rule['GroupOwnerId']!r} is not this account"
        )
        assert rule["IsEgress"] is True, f"an egress authorize answered IsEgress {rule['IsEgress']!r}"
        assert {(t["Key"], t["Value"]) for t in rule.get("Tags", [])} == {
            ("sim2real", name), ("Name", name)
        }, f"each rule carries the requested tags, got {rule.get('Tags')!r}"
    ids = {r["SecurityGroupRuleId"] for r in echoed}
    assert len(ids) == 3, f"each range must get its own rule id, got {sorted(ids)!r}"
    assert implicit_id not in ids, "the authorize echoed the pre-existing implicit rule"
    want = {
        ("tcp", 443, 443, _WEB_A, "web-a"),
        ("tcp", 443, 443, _WEB_B, "web-b"),
        ("udp", 53, 53, _DNS, "dns"),
    }
    assert {_shape(r) for r in echoed} == want, (
        f"the echoed rules were {sorted(_shape(r) for r in echoed)!r}, expected {sorted(want)!r}"
    )
    by_cidr = {r["CidrIpv4"]: r["SecurityGroupRuleId"] for r in echoed}

    listed = _until(lambda: _egress_rules(ec2, group_id), lambda r: ids <= set(r),
                    "DescribeSecurityGroupRules listing the three echoed ids")
    assert set(listed) == ids | {implicit_id}, (
        f"the group's egress rules are {sorted(listed)!r}; expected the three new ids and the "
        f"implicit rule"
    )
    assert {_shape(listed[i]) for i in ids} == want, (
        f"the listed rules read {sorted(_shape(listed[i]) for i in ids)!r}, expected {sorted(want)!r}"
    )

    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0][
        "IpPermissionsEgress"]
    tcp = [p for p in perms if p["IpProtocol"] == "tcp"]
    assert len(tcp) == 1, f"the tcp 443 ranges must share one permission entry, got {tcp!r}"
    assert sorted(r["CidrIp"] for r in tcp[0]["IpRanges"]) == [_WEB_A, _WEB_B], (
        f"the tcp 443 permission holds {tcp[0]['IpRanges']!r}, expected both web ranges"
    )

    revoked = ec2.revoke_security_group_egress(
        GroupId=group_id, SecurityGroupRuleIds=[by_cidr[_WEB_B]]
    )
    assert revoked.get("Return") is True, f"revoking one rule id must Return true, got {revoked!r}"
    remaining = _until(lambda: _egress_rules(ec2, group_id),
                       lambda r: by_cidr[_WEB_B] not in r,
                       "the revoked rule id leaving DescribeSecurityGroupRules")
    assert set(remaining) == {implicit_id, by_cidr[_WEB_A], by_cidr[_DNS]}, (
        f"revoking one id must leave the other two and the implicit rule, got {sorted(remaining)!r}"
    )
    perms = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0][
        "IpPermissionsEgress"]
    tcp = [p for p in perms if p["IpProtocol"] == "tcp"]
    assert len(tcp) == 1 and [r["CidrIp"] for r in tcp[0]["IpRanges"]] == [_WEB_A], (
        f"after the revoke the tcp 443 permission must hold only {_WEB_A}, got {tcp!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
