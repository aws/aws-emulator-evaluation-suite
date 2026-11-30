"""ec2mr-usg-delete-default-sg-rejected-cannotdelete."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-delete-default-sg-rejected-cannotdelete"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VPC's default security group refuses DeleteSecurityGroup with CannotDelete although it is
    unattached; its rules are still an ordinary mutable resource, so revoking and re-authorizing
    its self-reference succeeds throughout, and the group stays undeletable before and after.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    # A fresh VPC comes with exactly one group, its default. That is a documented default applied
    # by the service, not something the caller asked for.
    groups = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}]
    )["SecurityGroups"]
    assert len(groups) == 1, (
        f"a new VPC has {len(groups)} security group(s) "
        f"{[(g['GroupId'], g['GroupName']) for g in groups]!r}, expected exactly one (its default)"
    )
    default_sg = groups[0]
    assert default_sg["GroupName"] == "default", (
        f"the sole group in a new VPC is named {default_sg['GroupName']!r}, expected 'default'"
    )
    default_id = default_sg["GroupId"]

    # It is attached to nothing, so an ENI-attachment inventory lists it as unused.
    enis = ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [default_id]}]
    )["NetworkInterfaces"]
    assert enis == [], (
        f"the default group {default_id!r} is attached to "
        f"{[e['NetworkInterfaceId'] for e in enis]!r}, expected no ENI"
    )

    def _delete_default_or_raise() -> tuple[str, str]:
        try:
            ec2.delete_security_group(GroupId=default_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        raise AssertionError(
            f"deleting the default security group {default_id!r} of {vpc!r} succeeded — real AWS "
            f"refuses this with CannotDelete, and an inventory that recommends deleting it is "
            f"recommending an impossible action"
        )

    expected_message = (
        f"the specified group: \"{default_id}\" name: \"default\" cannot be deleted by a user"
    )
    code, message = _delete_default_or_raise()
    assert (code, message) == ("CannotDelete", expected_message), (
        f"deleting the default security group raised ({code!r}, {message!r}), expected "
        f"('CannotDelete', {expected_message!r})"
    )

    survived = ec2.describe_security_groups(GroupIds=[default_id])["SecurityGroups"]
    assert [g["GroupId"] for g in survived] == [default_id], (
        f"after the refused delete the default group reads back as "
        f"{[g['GroupId'] for g in survived]!r}, expected to survive"
    )

    # The self-reference AWS provisions on the default group at create time is an ordinary rule,
    # not part of the delete lock: it is revocable and re-authorizable like on any other group,
    # which the "undeletable" refusal above does not extend to.
    ingress = default_sg["IpPermissions"]
    assert len(ingress) == 1, (
        f"the default group's ingress is {ingress!r}, expected exactly one rule (self-reference)"
    )
    peers = [p["GroupId"] for p in ingress[0]["UserIdGroupPairs"]]
    assert peers == [default_id], (
        f"the default group's sole ingress rule references {peers!r}, expected only itself"
    )

    self_reference = [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": default_id}]}]
    revoked = ec2.revoke_security_group_ingress(GroupId=default_id, IpPermissions=self_reference)
    assert revoked.get("Return") is True, (
        f"RevokeSecurityGroupIngress on the default group's self-reference returned {revoked!r}, "
        f"expected Return=true"
    )
    emptied = ec2.describe_security_groups(GroupIds=[default_id])["SecurityGroups"][0]
    assert emptied["IpPermissions"] == [], (
        f"after revoking the self-reference the default group's ingress reads "
        f"{emptied['IpPermissions']!r}, expected empty"
    )

    # Revoking its sole rule does not make the group any more deletable: the refusal is keyed on
    # the group being its VPC's default, not on it carrying rules.
    code_again, message_again = _delete_default_or_raise()
    assert (code_again, message_again) == ("CannotDelete", expected_message), (
        f"deleting the now-ruleless default group raised ({code_again!r}, {message_again!r}), "
        f"expected ('CannotDelete', {expected_message!r})"
    )

    authorized = ec2.authorize_security_group_ingress(GroupId=default_id, IpPermissions=self_reference)
    assert authorized.get("Return") is True, (
        f"AuthorizeSecurityGroupIngress restoring the default group's self-reference returned "
        f"{authorized!r}, expected Return=true"
    )
    restored = ec2.describe_security_groups(GroupIds=[default_id])["SecurityGroups"][0]
    restored_peers = [p["GroupId"] for p in restored["IpPermissions"][0]["UserIdGroupPairs"]]
    assert restored_peers == [default_id], (
        f"after re-authorizing the self-reference the default group's ingress reads "
        f"{restored['IpPermissions']!r}, expected the self-reference back"
    )

    # Positive control: a NON-default group in the same VPC, equally unattached, deletes. This is
    # what isolates "is the VPC default" as the reason, rather than "deletes are refused here".
    ordinary = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-usg-ordinary-"),
        Description="non-default control group", VpcId=vpc,
        TagSpecifications=_tagspec("security-group"),
    )["GroupId"]

    def _delete_ordinary() -> None:
        try:
            ec2.delete_security_group(GroupId=ordinary)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidGroup.NotFound":
                return
            raise

    ctx.on_cleanup(_delete_ordinary)

    ec2.delete_security_group(GroupId=ordinary)
    left = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}]
    )["SecurityGroups"]
    assert [g["GroupId"] for g in left] == [default_id], (
        f"after deleting the control group the VPC holds "
        f"{[(g['GroupId'], g['GroupName']) for g in left]!r}, expected only the default group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
