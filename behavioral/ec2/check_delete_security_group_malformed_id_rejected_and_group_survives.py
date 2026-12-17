"""delete-security-group-malformed-id-rejected-and-group-survives."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-security-group-malformed-id-rejected-and-group-survives"
GROUP = "security-groups"
SERVICES = ["ec2"]

_TAG = [{"Key": "sim2real", "Value": "sg-malformed-delete"}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a group delete that has not settled yet (bounded backoff)."""
    delay = 1.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSecurityGroup with a GroupId that is not a well-formed group id is refused with
    InvalidGroupId.Malformed and deletes nothing; the real id then deletes the group for good.
    """
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_vpc(ec2, vpc_id), "InvalidVpcID.NotFound"))

    group_name = ctx.unique_name("sim2real-sgmal-")
    group_id = ec2.create_security_group(
        GroupName=group_name,
        Description="sim2real group for a malformed-id delete",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )

    bad_id = "sg-" + "z" * 17
    got_code, got_msg = _refusal(lambda: ec2.delete_security_group(GroupId=bad_id))
    assert (got_code, got_msg) == (
        "InvalidGroupId.Malformed", f"The security-group ID '{bad_id}' is malformed"
    ), (
        f"deleting a malformed group id answered {(got_code, got_msg)!r}"
    )

    survivors = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert [g["GroupId"] for g in survivors] == [group_id], (
        f"after the refused delete the own group must still be described, got {len(survivors)} group(s)"
    )
    assert survivors[0]["GroupName"] == group_name, (
        f"the surviving group is named {survivors[0]['GroupName']!r}, expected the created name"
    )

    deleted = ec2.delete_security_group(GroupId=group_id)
    assert deleted.get("Return") is True, f"deleting the real id must return true, got {deleted!r}"
    assert deleted.get("GroupId") == group_id, (
        f"the delete response names group {deleted.get('GroupId')!r}, expected the deleted one"
    )

    gone_code, gone_msg = _refusal(lambda: ec2.describe_security_groups(GroupIds=[group_id]))
    assert (gone_code, gone_msg) == ("InvalidGroup.NotFound", f"The security group '{group_id}' does not exist"), (
        f"describing the deleted group answered {(gone_code, gone_msg)!r}"
    )
    again_code, again_msg = _refusal(lambda: ec2.delete_security_group(GroupId=group_id))
    assert (again_code, again_msg) == (
        "InvalidGroup.NotFound",
        f"The security group '{group_id}' does not exist",
    ), f"deleting the group a second time answered {(again_code, again_msg)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
