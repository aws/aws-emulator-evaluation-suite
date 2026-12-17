"""allocate-address-in-an-unknown-network-border-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-in-an-unknown-network-border-group-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _refusal(call):
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(ec2, label):
    return ec2.describe_addresses(Filters=[{"Name": "tag:sim2real", "Values": [label]}])["Addresses"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AllocateAddress places the address in the network border group it names and reports it;
    a group the Region does not have is refused with InvalidParameterValue and allocates nothing.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-eipgrp-")
    tag_spec = [{"ResourceType": "elastic-ip", "Tags": [{"Key": "sim2real", "Value": label}]}]

    group = ctx.region
    made = ec2.allocate_address(Domain="vpc", NetworkBorderGroup=group, TagSpecifications=tag_spec)
    allocation_id = made["AllocationId"]
    ctx.on_cleanup(_teardown(lambda a=allocation_id: ec2.release_address(AllocationId=a),
                             "InvalidAllocationID.NotFound"))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{17}", allocation_id), (
        f"AllocationId {allocation_id!r} is not eipalloc- followed by 17 hex digits"
    )
    assert (made.get("NetworkBorderGroup"), made.get("Domain")) == (group, "vpc"), (
        f"AllocateAddress answered group {made.get('NetworkBorderGroup')!r} and domain "
        f"{made.get('Domain')!r}, expected {group!r} and 'vpc'"
    )

    deadline = time.monotonic() + 120
    while True:
        in_group = ec2.describe_addresses(
            Filters=[{"Name": "network-border-group", "Values": [group]},
                     {"Name": "tag:sim2real", "Values": [label]}]
        )["Addresses"]
        if in_group or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [(a["AllocationId"], a["NetworkBorderGroup"], a["PublicIp"]) for a in in_group] == [
        (allocation_id, group, made["PublicIp"])
    ], f"DescribeAddresses filtered on group {group!r} returned {in_group!r}"

    unknown = f"{ctx.region}-zzz-9"

    def allocate_unknown():
        stray = ec2.allocate_address(Domain="vpc", NetworkBorderGroup=unknown, TagSpecifications=tag_spec)
        ctx.on_cleanup(_teardown(lambda a=stray["AllocationId"]: ec2.release_address(AllocationId=a),
                                 "InvalidAllocationID.NotFound"))
        return stray

    refused = _refusal(allocate_unknown)
    assert refused == (
        "InvalidParameterValue", unknown
    ), f"allocating in group {unknown!r} answered {refused!r}"

    held = sorted(a["AllocationId"] for a in _tagged(ec2, label))
    assert held == [allocation_id], (
        f"after the refused allocation the run's tag marks {len(held)} addresses, expected only the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
