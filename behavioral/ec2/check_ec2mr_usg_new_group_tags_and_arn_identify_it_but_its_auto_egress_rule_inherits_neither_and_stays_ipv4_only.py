"""ec2mr-usg-new-group-tags-and-arn-identify-it-but-its-auto-egress-rule-inherits-neither-and-stays-ipv4-only."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = (
    "ec2mr-usg-new-group-tags-and-arn-identify-it-but-its-auto-egress-rule-inherits-neither-and-stays-ipv4-only"
)
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: it is the only handle cleanup can find the resource by."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group's own tags, ARN and OwnerId name this account and this group; its auto-created
    default egress rule inherits none of the group's tags and carries only the documented IPv4
    allow-all, never an IPv6 range alongside it.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.80.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 1, "MaxAttempts": 90}
    )

    name = ctx.unique_name("sim2real-usg-defaults-")
    gid = ec2.create_security_group(
        GroupName=name, Description="round trip and defaults probe", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=gid))

    group = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]

    # The tag given at create is on the GROUP, read back through an independent call.
    group_tags = {t["Key"]: t["Value"] for t in group.get("Tags", [])}
    assert group_tags.get("sim2real") == "ec2mr-usg", (
        f"group tags read back as {group.get('Tags')!r}, expected sim2real=ec2mr-usg among them"
    )

    # The group's ARN and OwnerId name this account and this group, never a placeholder.
    expected_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:security-group/{gid}"
    assert group.get("SecurityGroupArn") == expected_arn, (
        f"SecurityGroupArn is {group.get('SecurityGroupArn')!r}, expected {expected_arn!r}"
    )
    assert group["OwnerId"] == ctx.account, (
        f"the group reports OwnerId {group['OwnerId']!r}, expected the calling account {ctx.account!r}"
    )

    # The one auto-created egress rule stays IPv4-only: no IPv6 range rides along with the default.
    egress = group["IpPermissionsEgress"]
    assert len(egress) == 1, (
        f"a new security group carries {len(egress)} egress rule(s) {egress!r}, expected exactly "
        f"the one all-traffic default AWS applies"
    )
    rule = egress[0]
    assert rule.get("Ipv6Ranges", []) == [], (
        f"the auto-created egress rule carries IPv6 ranges {rule.get('Ipv6Ranges')!r}; AWS documents "
        f"only an IPv4 0.0.0.0/0 default, and a seeded IPv6 range silently widens what the group permits"
    )

    # And the rule object itself carries none of the group's tags: tagging the group at create
    # does not cascade onto the rule DescribeSecurityGroupRules reports.
    listed = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [gid]}]
    )["SecurityGroupRules"]
    assert len(listed) == 1, (
        f"DescribeSecurityGroupRules must report exactly the one auto-created rule, got {listed!r}"
    )
    assert listed[0].get("Tags", []) == [], (
        f"the auto-created egress rule carries tags {listed[0].get('Tags')!r}; a tag applied to the "
        f"group at create must not appear on the rule DescribeSecurityGroupRules reports"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
