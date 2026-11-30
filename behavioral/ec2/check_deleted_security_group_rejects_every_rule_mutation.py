"""deleted-security-group-rejects-every-rule-mutation."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-security-group-rejects-every-rule-mutation"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_RULE = {
    "IpProtocol": "tcp",
    "FromPort": 7000,
    "ToPort": 7000,
    "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Authorizing ingress or egress and revoking ingress on a deleted security group id are
    each refused with InvalidGroup.NotFound, while the same ingress authorize on a live sibling
    group in the same VPC succeeds and reads back exactly."""
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": "1"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    dead_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sg-dead-"),
        Description="sim2real behavioral test sg, deleted before use",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "1"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=dead_id), "InvalidGroup.NotFound"))

    live_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sg-live-"),
        Description="sim2real behavioral test sg, kept for the duration",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "1"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=live_id), "InvalidGroup.NotFound"))

    ec2.delete_security_group(GroupId=dead_id)

    _not_found = ("InvalidGroup.NotFound", f"The security group '{dead_id}' does not exist")

    def _assert_not_found(fn) -> None:
        expect_error(fn, *_not_found)
        expect_error(lambda: ec2.describe_security_groups(GroupIds=[dead_id]), *_not_found)

    _assert_not_found(
        lambda: ec2.authorize_security_group_ingress(
            GroupId=dead_id, IpPermissions=[_RULE]
        )
    )
    _assert_not_found(
        lambda: ec2.authorize_security_group_egress(
            GroupId=dead_id, IpPermissions=[_RULE]
        )
    )
    _assert_not_found(
        lambda: ec2.revoke_security_group_ingress(
            GroupId=dead_id, IpPermissions=[_RULE]
        )
    )

    # Positive control: the identical ingress authorize succeeds on a live sibling
    # group in the same VPC, and the rule reads back.
    ec2.authorize_security_group_ingress(GroupId=live_id, IpPermissions=[_RULE])
    perms = ec2.describe_security_groups(GroupIds=[live_id])["SecurityGroups"][0][
        "IpPermissions"
    ]
    expected_perms = [{
        "IpProtocol": "tcp",
        "FromPort": 7000,
        "ToPort": 7000,
        "UserIdGroupPairs": [],
        "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
        "Ipv6Ranges": [],
        "PrefixListIds": [],
    }]
    assert perms == expected_perms, (
        f"live sibling group read back ingress {perms!r}, expected exactly {expected_perms!r}"
    )


def expect_error(fn, code: str, message: str) -> None:
    """Call fn(); assert it raises a ClientError with exactly this code and message."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected a ClientError {code!r} but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
