"""release-address-with-unknown-network-border-group-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "release-address-with-unknown-network-border-group-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _release(ec2, allocation_id):
    try:
        ec2.release_address(AllocationId=allocation_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReleaseAddress naming a network border group the Region does not have is refused with
    InvalidParameterValue and keeps the address; naming the address's own group then releases it.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-eipnbg-")

    allocated = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )
    allocation_id = allocated["AllocationId"]
    ctx.on_cleanup(lambda a=allocation_id: _release(ec2, a))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{17}", allocation_id), (
        f"AllocationId {allocation_id!r} is not of the form eipalloc-<17 hex>"
    )

    held = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert [a["AllocationId"] for a in held] == [allocation_id], f"DescribeAddresses returned {held!r}"
    own_group = held[0]["NetworkBorderGroup"]
    assert own_group == ctx.region, (
        f"an address allocated without a group sits in {own_group!r}, expected the Region {ctx.region!r}"
    )

    unknown_group = f"{ctx.region}-sim-1"
    code, message = _refusal(
        lambda: ec2.release_address(AllocationId=allocation_id, NetworkBorderGroup=unknown_group)
    )
    assert (code, message) == (
        "InvalidParameterValue",
        f"invalid value for parameter network-border-group: {unknown_group}",
    ), f"releasing through group {unknown_group!r} answered {(code, message)!r}"

    still = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert [a["PublicIp"] for a in still] == [allocated["PublicIp"]], (
        f"the refused release changed the address: DescribeAddresses now returns {still!r}"
    )

    ec2.release_address(AllocationId=allocation_id, NetworkBorderGroup=own_group)
    code, message = _refusal(lambda: ec2.describe_addresses(AllocationIds=[allocation_id]))
    assert (code, message) == (
        "InvalidAllocationID.NotFound",
        f"The allocation ID '{allocation_id}' does not exist",
    ), f"reading the released address answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
