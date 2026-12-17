"""allocate-address-from-an-unknown-public-ipv4-pool-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-from-an-unknown-public-ipv4-pool-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

# A well-formed pool id that names no pool in any account.
_UNKNOWN_POOL = "ipv4pool-ec2-0a1b2c3d4e5f60718"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(ctx, ec2, call):
    """(code, message) of the refusal; an allocation that succeeds is released, then raises."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    alloc = made.get("AllocationId")
    if alloc:
        ctx.on_cleanup(
            _teardown(lambda a=alloc: ec2.release_address(AllocationId=a), "InvalidAllocationID.NotFound")
        )
    raise AssertionError(f"AllocateAddress from an unknown pool succeeded: {made!r}")


def _tagged(ec2, value: str):
    return ec2.describe_addresses(Filters=[{"Name": "tag:sim2real", "Values": [value]}])["Addresses"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AllocateAddress naming a public IPv4 pool that does not exist is refused with
    InvalidPublicIpv4Pool.NotFound and allocates nothing, while the same request from the amazon
    pool allocates an address that DescribeAddresses lists.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-eip-pool-")

    def allocate(pool: str):
        return ec2.allocate_address(
            Domain="vpc",
            PublicIpv4Pool=pool,
            TagSpecifications=[
                {"ResourceType": "elastic-ip", "Tags": [{"Key": "sim2real", "Value": label}]}
            ],
        )

    code_msg = _refused(ctx, ec2, lambda: allocate(_UNKNOWN_POOL))
    want = ("InvalidPublicIpv4Pool.NotFound", f"The pool ID '{_UNKNOWN_POOL}' does not exist.")
    assert code_msg == want, f"expected {want!r}, got {code_msg!r}"

    control = allocate("amazon")
    alloc_id = control["AllocationId"]
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", alloc_id), f"unexpected allocation id {alloc_id!r}"
    ctx.on_cleanup(
        _teardown(lambda a=alloc_id: ec2.release_address(AllocationId=a), "InvalidAllocationID.NotFound")
    )
    assert control.get("PublicIpv4Pool") == "amazon", (
        f"control allocation should come from the amazon pool, got {control.get('PublicIpv4Pool')!r}"
    )

    # Once the control shows up under the shared tag, the refused request is proven to have
    # added nothing beside it.
    deadline = time.monotonic() + 120
    listed = _tagged(ec2, label)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _tagged(ec2, label)
    ids = [a["AllocationId"] for a in listed]
    assert ids == [alloc_id], (
        f"only the control allocation should carry the tag; found {len(ids)} allocation(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
