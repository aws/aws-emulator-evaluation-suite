"""ec2mr-usg-duplicate-group-name-in-vpc-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-duplicate-group-name-in-vpc-rejected"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group name is unique per VPC, not per region: the same name in a second VPC
    is accepted, but a second create with that name in the first VPC is refused.
    """
    ec2 = ctx.client("ec2")

    first = ec2.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=first))
    second = ec2.create_vpc(CidrBlock="10.76.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=second))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[first, second], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    name = ctx.unique_name("sim2real-usg-dupname-")

    original = ec2.create_security_group(
        GroupName=name, Description="first holder of the name", VpcId=first,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=original))

    # The negative: same name, same VPC.
    try:
        ec2.create_security_group(
            GroupName=name, Description="duplicate within one VPC", VpcId=first,
            TagSpecifications=_tagspec("security-group"),
        )
        raise AssertionError(
            f"creating a second security group named {name!r} in {first!r} succeeded — real AWS "
            f"refuses this with InvalidGroup.Duplicate, and an emulator that accepts it lets two "
            f"groups in one VPC share a name"
        )
    except ClientError as exc:
        error = exc.response["Error"]
        code = error["Code"]
        assert code == "InvalidGroup.Duplicate", (
            f"a duplicate group name in one VPC raised {code!r}, expected 'InvalidGroup.Duplicate'"
        )
        expected_message = f"The security group '{name}' already exists for VPC '{first}'"
        assert error.get("Message") == expected_message, (
            f"expected the message {expected_message!r}, got {error.get('Message')!r}"
        )

    # Nothing was created by the refused call.
    in_first = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [name]},
                 {"Name": "vpc-id", "Values": [first]}]
    )["SecurityGroups"]
    assert [g["GroupId"] for g in in_first] == [original], (
        f"VPC {first!r} holds {[g['GroupId'] for g in in_first]!r} under the name {name!r}, "
        f"expected only {original!r} — the refused create must leave no residue"
    )

    # Positive control: the SAME name in a DIFFERENT VPC is accepted, which is what proves the
    # constraint is scoped to the VPC rather than being a blanket refusal of the name.
    twin = ec2.create_security_group(
        GroupName=name, Description="same name in a second VPC", VpcId=second,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=twin))

    assert twin != original, (
        f"the second VPC returned the same group id {twin!r} as the first — two distinct groups "
        f"must have distinct ids even when they share a name"
    )

    # And the name now resolves to two groups region-wide, one per VPC.
    region_wide = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [name]}]
    )["SecurityGroups"]
    by_vpc = {g["VpcId"]: g["GroupId"] for g in region_wide}
    assert by_vpc == {first: original, second: twin}, (
        f"region-wide, the name {name!r} resolves to {by_vpc!r}, expected exactly one group in "
        f"each of {first!r} and {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
