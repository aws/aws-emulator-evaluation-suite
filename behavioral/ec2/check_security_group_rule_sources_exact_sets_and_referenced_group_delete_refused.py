"""security-group-rule-sources-exact-sets-and-referenced-group-delete-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-rule-sources-exact-sets-and-referenced-group-delete-refused"
GROUP = "security-group"
SERVICES = ["ec2"]


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "1"}]}]


def _wait_vpc_available(ec2, vpc_id, timeout_s=90) -> None:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"]
        if last == "available":
            return
        time.sleep(2)
    raise AssertionError(f"vpc {vpc_id} never reached available in {timeout_s}s (last {last!r})")


def _delete_sg_quiet(ec2, group_id) -> None:
    """Cleanup: delete the group, tolerating one already gone."""
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group's ingress rules from a sibling-group reference, a CIDR and a self-reference round
    trip exactly in both DescribeSecurityGroups and DescribeSecurityGroupRules; deleting the
    referenced sibling while the reference stands is refused DependencyViolation and it survives.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc_id))
    _wait_vpc_available(ec2, vpc_id)

    group_a = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-a-"),
        Description="sibling group referenced by group b ingress",
        VpcId=vpc_id,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_quiet(ec2, group_a))

    group_b = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-b-"),
        Description="group under test, with three ingress rule sources",
        VpcId=vpc_id,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_quiet(ec2, group_b))

    # A fresh unattached control group deletes cleanly -- the account is not simply refusing
    # every DeleteSecurityGroup call, which is what makes the refusal on group_a below meaningful.
    control = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-ctrl-"),
        Description="unreferenced control group",
        VpcId=vpc_id,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ec2.delete_security_group(GroupId=control)
    still_there = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [control]}]
    )["SecurityGroups"]
    assert still_there == [], (
        f"the unreferenced control group {control!r} must be gone after its own delete, "
        f"got {still_there!r}"
    )

    auth = ec2.authorize_security_group_ingress(
        GroupId=group_b,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "UserIdGroupPairs": [{"GroupId": group_a, "Description": "from-a"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 8443,
                "ToPort": 8443,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            },
            {
                "IpProtocol": "-1",
                "UserIdGroupPairs": [{"GroupId": group_b}],
            },
        ],
    )

    echoed = auth["SecurityGroupRules"]
    assert len(echoed) == 3, f"the authorize response must echo exactly 3 rules, got {echoed!r}"
    echoed_from_a = next((r for r in echoed if r.get("ReferencedGroupInfo", {}).get("GroupId") == group_a), None)
    assert echoed_from_a is not None, f"no echoed rule references group_a {group_a!r}: {echoed!r}"
    echoed_cidr = next((r for r in echoed if r.get("CidrIpv4") == "10.0.0.0/8"), None)
    assert echoed_cidr is not None, f"no echoed rule carries CidrIpv4 10.0.0.0/8: {echoed!r}"
    echoed_self = next(
        (r for r in echoed if r.get("ReferencedGroupInfo", {}).get("GroupId") == group_b), None
    )
    assert echoed_self is not None, f"no echoed rule references group_b itself {group_b!r}: {echoed!r}"
    assert echoed_from_a["ReferencedGroupInfo"].get("UserId") == ctx.account, (
        f"the sibling-group rule's ReferencedGroupInfo.UserId must be {ctx.account!r}, "
        f"got {echoed_from_a['ReferencedGroupInfo']!r}"
    )

    # --- DescribeSecurityGroups: exactly three IpPermissions, each source intact ---
    sg = ec2.describe_security_groups(GroupIds=[group_b])["SecurityGroups"][0]
    perms = sg["IpPermissions"]
    assert len(perms) == 3, f"DescribeSecurityGroups must list exactly 3 ingress rules, got {perms!r}"

    perm_from_a = next((p for p in perms if p.get("FromPort") == 443), None)
    assert perm_from_a is not None, f"no ingress permission for port 443 in {perms!r}"
    assert perm_from_a["UserIdGroupPairs"] == [
        {"GroupId": group_a, "UserId": ctx.account, "Description": "from-a"}
    ], f"the 443 permission's UserIdGroupPairs is {perm_from_a['UserIdGroupPairs']!r}"

    perm_cidr = next((p for p in perms if p.get("FromPort") == 8443), None)
    assert perm_cidr is not None, f"no ingress permission for port 8443 in {perms!r}"
    assert perm_cidr["IpRanges"] == [{"CidrIp": "10.0.0.0/8"}], (
        f"the 8443 permission's IpRanges is {perm_cidr['IpRanges']!r}"
    )

    perm_self = next((p for p in perms if p["IpProtocol"] == "-1"), None)
    assert perm_self is not None, f"no all-traffic ingress permission in {perms!r}"
    assert perm_self["UserIdGroupPairs"] == [{"GroupId": group_b, "UserId": ctx.account}], (
        f"the all-traffic permission's UserIdGroupPairs is {perm_self['UserIdGroupPairs']!r}"
    )

    # --- DescribeSecurityGroupRules: the same three ingress rules, plus the default egress ---
    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [group_b]}]
    )["SecurityGroupRules"]
    ingress_rules = [r for r in rules if not r["IsEgress"]]
    egress_rules = [r for r in rules if r["IsEgress"]]
    assert len(ingress_rules) == 3, f"expected exactly 3 ingress rules, got {ingress_rules!r}"
    assert len(egress_rules) == 1, f"expected exactly 1 default egress rule, got {egress_rules!r}"

    rule_from_a = next(
        (r for r in ingress_rules if r.get("ReferencedGroupInfo", {}).get("GroupId") == group_a), None
    )
    assert rule_from_a is not None, f"no ingress rule references group_a {group_a!r}: {ingress_rules!r}"
    assert rule_from_a["FromPort"] == 443 and rule_from_a["ToPort"] == 443, (
        f"the group_a ingress rule has ports {rule_from_a.get('FromPort')}..{rule_from_a.get('ToPort')}"
    )

    rule_cidr = next((r for r in ingress_rules if r.get("CidrIpv4") == "10.0.0.0/8"), None)
    assert rule_cidr is not None, f"no ingress rule carries CidrIpv4 10.0.0.0/8: {ingress_rules!r}"
    assert rule_cidr["FromPort"] == 8443 and rule_cidr["ToPort"] == 8443, (
        f"the CIDR ingress rule has ports {rule_cidr.get('FromPort')}..{rule_cidr.get('ToPort')}"
    )

    rule_self = next(
        (r for r in ingress_rules if r.get("ReferencedGroupInfo", {}).get("GroupId") == group_b), None
    )
    assert rule_self is not None, f"no ingress rule references group_b itself {group_b!r}: {ingress_rules!r}"
    assert rule_self["IpProtocol"] == "-1", (
        f"the self-reference rule's IpProtocol is {rule_self['IpProtocol']!r}, expected '-1'"
    )

    default_egress = egress_rules[0]
    assert default_egress["IpProtocol"] == "-1", (
        f"the default egress rule's IpProtocol is {default_egress['IpProtocol']!r}, expected '-1'"
    )
    assert default_egress.get("CidrIpv4") == "0.0.0.0/0", (
        f"the default egress rule's CidrIpv4 is {default_egress.get('CidrIpv4')!r}, expected '0.0.0.0/0'"
    )

    # --- the negative: deleting group_a while group_b's rule still references it is refused ---
    try:
        result = ec2.delete_security_group(GroupId=group_a)
        raise AssertionError(
            f"deleting {group_a!r} succeeded while {group_b!r} still holds an ingress rule "
            f"naming it, got {result!r}"
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        want = ("DependencyViolation", f"resource {group_a} has a dependent object")
        assert got == want, f"deleting the referenced group raised {got!r}, expected {want!r}"

    # group_a is still there -- the refusal was a refusal, not a silent delete
    survived = ec2.describe_security_groups(GroupIds=[group_a])["SecurityGroups"]
    assert [g["GroupId"] for g in survived] == [group_a], (
        f"after the refused delete, DescribeSecurityGroups returned "
        f"{[g['GroupId'] for g in survived]!r}, expected {[group_a]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
