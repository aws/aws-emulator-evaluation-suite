"""ingress-request-with-three-permissions-adds-three-independently-revocable-rules."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingress-request-with-three-permissions-adds-three-independently-revocable-rules"
GROUP = "security-group-rules"
SERVICES = ["ec2"]


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _undo(fn, *gone: str):
    """Run a delete; only the resource's own not-found codes count as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _shaped(value, pattern: str, what: str):
    """Return ``value`` once it matches the id shape AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern}"
    )
    return value


def _ingress_rules(ec2, group_id: str) -> dict:
    """Every ingress rule of the group, by rule id, read through DescribeSecurityGroupRules."""
    found = {}
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"]:
                found[rule["SecurityGroupRuleId"]] = rule
    return found


def _until(read, done, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _source(rule: dict):
    if rule.get("CidrIpv4"):
        return ("v4", rule["CidrIpv4"])
    if rule.get("CidrIpv6"):
        return ("v6", rule["CidrIpv6"])
    return ("group", rule.get("ReferencedGroupInfo", {}).get("GroupId"))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One AuthorizeSecurityGroupIngress call carrying three IpPermissions (IPv4, IPv6, group source)
    adds three rules with their own ids; revoking one id leaves exactly the other two.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgbatch-")

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"][
        "VpcId"
    ]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the new VPC id")

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real batched ingress", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(
        _undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    _shaped(group_id, r"sg-[0-9a-f]{8,17}", "the new security group id")

    permissions = [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "198.51.100.0/24", "Description": "https from doc range"}]},
        {"IpProtocol": "udp", "FromPort": 5000, "ToPort": 5010,
         "Ipv6Ranges": [{"CidrIpv6": "2001:db8:61::/48", "Description": "udp from v6 range"}]},
        {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1,
         "UserIdGroupPairs": [{"GroupId": group_id, "Description": "echo from members"}]},
    ]
    resp = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permissions)
    assert resp.get("Return") is True, f"Return was {resp.get('Return')!r}"

    added = resp.get("SecurityGroupRules", [])
    got = sorted(
        (r["IpProtocol"], r["FromPort"], r["ToPort"], _source(r), r.get("Description"))
        for r in added
    )
    want = sorted([
        ("tcp", 443, 443, ("v4", "198.51.100.0/24"), "https from doc range"),
        ("udp", 5000, 5010, ("v6", "2001:db8:61::/48"), "udp from v6 range"),
        ("icmp", 8, -1, ("group", group_id), "echo from members"),
    ])
    assert got == want, f"the response's added rules were {got!r}, expected {want!r}"
    ids = {_shaped(r.get("SecurityGroupRuleId"), r"sgr-[0-9a-f]{8,17}", "an added rule id")
           for r in added}
    assert len(ids) == 3, f"three entries should get three distinct rule ids, got {len(ids)}"
    assert all(r["GroupId"] == group_id and r["IsEgress"] is False for r in added), (
        f"each added rule should be an ingress rule of the group: {added!r}"
    )

    listed = _until(
        lambda: _ingress_rules(ec2, group_id), lambda rules: set(rules) == ids,
        "the group's ingress rules matching the three returned ids",
    )
    listed_shape = sorted(
        (r["IpProtocol"], r["FromPort"], r["ToPort"], _source(r), r.get("Description"))
        for r in listed.values()
    )
    assert listed_shape == want, f"DescribeSecurityGroupRules shows {listed_shape!r}"

    udp_id = next(r["SecurityGroupRuleId"] for r in added if r["IpProtocol"] == "udp")
    revoked = ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=[udp_id])
    assert revoked.get("Return") is True, f"revoke Return was {revoked.get('Return')!r}"

    left = _until(
        lambda: _ingress_rules(ec2, group_id), lambda rules: set(rules) == ids - {udp_id},
        "the two unrevoked rules remaining",
    )
    protocols = sorted(r["IpProtocol"] for r in left.values())
    assert protocols == ["icmp", "tcp"], f"after revoking the udp rule the group holds {protocols!r}"

    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    perms = sorted((p["IpProtocol"], p.get("FromPort"), p.get("ToPort")) for p in group["IpPermissions"])
    assert perms == [("icmp", 8, -1), ("tcp", 443, 443)], (
        f"DescribeSecurityGroups IpPermissions after the revoke were {perms!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
