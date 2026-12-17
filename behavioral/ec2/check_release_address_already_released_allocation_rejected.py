"""release-address-already-released-allocation-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "release-address-already-released-allocation-rejected"
GROUP = "elastic-ips"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Releasing an Elastic IP allocation that was already released is refused with
    InvalidAllocationID.NotFound, after the first release succeeded and the address left the account.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ReleaseAddress.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-rerelease-")

    alloc = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{
            "ResourceType": "elastic-ip",
            "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}],
        }],
    )
    alloc_id = alloc["AllocationId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.release_address(AllocationId=alloc_id), "InvalidAllocationID.NotFound")
    )

    held = ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"]
    assert [a["PublicIp"] for a in held] == [alloc["PublicIp"]], (
        f"the new allocation read back as {len(held)} address(es)"
    )

    ec2.release_address(AllocationId=alloc_id)

    gone = ("InvalidAllocationID.NotFound", f"The allocation ID '{alloc_id}' does not exist")
    deadline = time.monotonic() + 60
    while True:
        try:
            listed = ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"]
        except ClientError as exc:
            err = exc.response.get("Error", {})
            seen = (err.get("Code"), err.get("Message"))
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the released allocation still lists {len(listed)} address(es)")
        time.sleep(1)
    assert seen == gone, f"reading the released allocation answered {seen!r}, expected {gone!r}"

    again = _refusal(lambda: ec2.release_address(AllocationId=alloc_id))
    assert again == gone, f"releasing it a second time answered {again!r}, expected {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
