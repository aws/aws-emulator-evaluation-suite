"""release-address-naming-another-existing-border-group-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "release-address-naming-another-existing-border-group-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _refused(call):
    """The (code, message) pair a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _give_back(ec2, allocation_id, border_group):
    """Release the address; an allocation that is already gone counts as released."""

    def undo() -> None:
        try:
            ec2.release_address(AllocationId=allocation_id, NetworkBorderGroup=border_group)
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReleaseAddress naming a real border group of the Region other than the address's own
    is refused InvalidAddressID.NotFound and keeps the address; its own group then releases it.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-eipnbg-")

    zones = ec2.describe_availability_zones(AllAvailabilityZones=True)["AvailabilityZones"]
    groups = {z["NetworkBorderGroup"] for z in zones if z.get("NetworkBorderGroup")}
    others = sorted(g for g in groups if g != ctx.region)
    assert ctx.region in groups and others, (
        f"the Region lists border groups {sorted(groups)!r}; expected its own and at least one more"
    )
    other_group = others[0]

    allocated = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{"ResourceType": "elastic-ip",
                            "Tags": [{"Key": "sim2real", "Value": label},
                                     {"Key": "Name", "Value": label}]}],
    )
    allocation_id = allocated["AllocationId"]
    ctx.on_cleanup(_give_back(ec2, allocation_id, ctx.region))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{17}", allocation_id), (
        f"AllocateAddress returned allocation id of shape {allocation_id!r}"
    )
    assert allocated["NetworkBorderGroup"] == ctx.region, (
        f"the address was allocated in group {allocated['NetworkBorderGroup']!r}, not {ctx.region!r}"
    )

    code, message = _refused(
        lambda: ec2.release_address(AllocationId=allocation_id, NetworkBorderGroup=other_group)
    )
    assert (code, message) == (
        "InvalidAddressID.NotFound",
        f"The address ID '{allocation_id}' does not exist",
    ), f"releasing through border group {other_group!r} answered {(code, message)!r}"

    kept = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    assert [a["PublicIp"] for a in kept] == [allocated["PublicIp"]], (
        f"after the refused release DescribeAddresses returned {kept!r}"
    )

    ec2.release_address(AllocationId=allocation_id, NetworkBorderGroup=ctx.region)
    code, message = _refused(lambda: ec2.describe_addresses(AllocationIds=[allocation_id]))
    assert (code, message) == (
        "InvalidAllocationID.NotFound",
        f"The allocation ID '{allocation_id}' does not exist",
    ), f"reading the address after its release answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
