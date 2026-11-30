"""ec2mr-usg-delete-referenced-sg-fails-dependency-violation."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-delete-referenced-sg-fails-dependency-violation"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a group another group's rule names fails DependencyViolation until the rule goes.

    Unused by ENI attachment looks safe to delete; the rule in the other group is what blocks
    it, and revoking that rule flips the identical delete from refusal to success.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    state = {"deleted": False}

    referenced = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-dep-target-"),
        Description="named by the referrer ingress rule", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]

    def _delete_referenced_net() -> None:
        """The cleanup slot: the graded path below already deletes it on success."""
        if state["deleted"]:
            return
        try:
            ec2.delete_security_group(GroupId=referenced)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
                raise

    ctx.on_cleanup(_delete_referenced_net)

    referrer = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-dep-referrer-"),
        Description="holds the dependent rule", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=referrer))

    perm = {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
            "UserIdGroupPairs": [{"GroupId": referenced}]}
    revoked = {"done": False}

    def _revoke_net() -> None:
        if revoked["done"]:
            return
        try:
            ec2.revoke_security_group_ingress(GroupId=referrer, IpPermissions=[perm])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidPermission.NotFound":
                raise

    ctx.on_cleanup(_revoke_net)
    ec2.authorize_security_group_ingress(GroupId=referrer, IpPermissions=[perm])

    # The group is attached to no ENI, which is exactly what makes the refusal surprising.
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [referenced]}]
    )["NetworkInterfaces"]
    assert enis == [], (
        f"expected {referenced!r} attached to no ENI, found "
        f"{[e['NetworkInterfaceId'] for e in enis]!r}"
    )

    # The negative: the delete must be refused, with this exact code.
    try:
        ec2.delete_security_group(GroupId=referenced)
        raise AssertionError(
            f"deleting {referenced!r} succeeded while {referrer!r} still holds an ingress rule "
            f"naming it — real AWS refuses this with DependencyViolation, so an emulator that "
            f"accepts it will report a group as safely deletable when it is not"
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        want = ("DependencyViolation", f"resource {referenced} has a dependent object")
        assert got == want, f"deleting a referenced group raised {got!r}, expected {want!r}"

    # The group is still there — the refusal was a refusal, not a silent delete.
    still = ec2.describe_security_groups(GroupIds=[referenced])["SecurityGroups"]
    assert [g["GroupId"] for g in still] == [referenced], (
        f"after the refused delete, DescribeSecurityGroups returned "
        f"{[g['GroupId'] for g in still]!r}, expected the group to survive"
    )

    # Positive control: remove the only reference and the SAME call now succeeds. Without this the
    # check would pass against an emulator that refuses every DeleteSecurityGroup.
    ec2.revoke_security_group_ingress(GroupId=referrer, IpPermissions=[perm])
    revoked["done"] = True
    ec2.delete_security_group(GroupId=referenced)
    state["deleted"] = True

    gone = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [referenced]}]
    )["SecurityGroups"]
    assert gone == [], (
        f"after revoking the rule and deleting, the group still lists as "
        f"{[g['GroupId'] for g in gone]!r} — the delete must take effect once the dependency is gone"
    )

    # The dead id is not just absent from a list — it is unusable: a second delete on it fails.
    try:
        ec2.delete_security_group(GroupId=referenced)
        raise AssertionError(
            f"a second delete of the already-deleted group {referenced!r} succeeded; "
            f"expected 'InvalidGroup.NotFound'"
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "InvalidGroup.NotFound", (
            f"a second delete of the already-deleted group raised {code!r}, "
            f"expected 'InvalidGroup.NotFound'"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
