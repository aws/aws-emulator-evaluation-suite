"""ec2mr-usg-cross-vpc-group-reference-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-cross-vpc-group-reference-rejected"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupIngress naming a group in another VPC fails InvalidGroup.NotFound with
    "You have specified two resources that belong to different networks." and adds no rule; the same
    rule naming a same-VPC group is accepted.
    """
    ec2 = ctx.client("ec2")

    left = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=left))
    right = ec2.create_vpc(CidrBlock="10.78.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=right))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[left, right], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    here = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-here-"),
        Description="holds the rule under test", VpcId=left,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=here))

    elsewhere = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-elsewhere-"),
        Description="lives in the other VPC", VpcId=right,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=elsewhere))

    # The negative: reference a real, existing group that simply lives in another VPC.
    try:
        ec2.authorize_security_group_ingress(
            GroupId=here,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                            "UserIdGroupPairs": [{"GroupId": elsewhere}]}],
        )
        raise AssertionError(
            f"a rule on {here!r} (in {left!r}) referencing {elsewhere!r} (in {right!r}) was "
            f"accepted — real AWS refuses a cross-VPC group reference with InvalidGroup.NotFound"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
        assert code == "InvalidGroup.NotFound", (
            f"a cross-VPC group reference raised {code!r}, expected 'InvalidGroup.NotFound' — the "
            f"group plainly exists, so the service is reporting it as unreachable, not as absent"
        )
        assert message == "You have specified two resources that belong to different networks.", (
            f"a cross-VPC group reference's message was {message!r}, expected the generic "
            f"different-networks text — it never names {elsewhere!r} or either VPC"
        )

    # The refused call left no rule behind.
    rules = ec2.describe_security_groups(GroupIds=[here])["SecurityGroups"][0]["IpPermissions"]
    assert rules == [], (
        f"after the refused authorize, {here!r} carries ingress rules {rules!r}, expected none"
    )

    # Positive control: the same shape WITHIN one VPC is accepted, isolating the VPC boundary as
    # the reason rather than the group-pair form itself.
    sibling = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-sibling-"),
        Description="same VPC as the rule holder", VpcId=left,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sibling))

    perm = {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
            "UserIdGroupPairs": [{"GroupId": sibling}]}
    ctx.on_cleanup(
        lambda: ec2.revoke_security_group_ingress(GroupId=here, IpPermissions=[perm])
    )
    ec2.authorize_security_group_ingress(GroupId=here, IpPermissions=[perm])

    pairs = [
        p["GroupId"]
        for perm_out in ec2.describe_security_groups(GroupIds=[here])["SecurityGroups"][0]["IpPermissions"]
        for p in perm_out.get("UserIdGroupPairs", [])
    ]
    assert pairs == [sibling], (
        f"the same-VPC rule on {here!r} records group pairs {pairs!r}, expected exactly "
        f"[{sibling!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
