"""allocate-address-recovering-an-address-still-held-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-recovering-an-address-still-held-rejected"
GROUP = "elastic-ip-recovery"
SERVICES = ["ec2"]


def _release(ec2, allocation_id: str) -> None:
    """Release ``allocation_id``; an allocation that no longer exists is already done."""
    try:
        ec2.release_address(AllocationId=allocation_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
            raise


def _tagged(phase: str) -> list:
    return [{"ResourceType": "elastic-ip", "Tags": [
        {"Key": "sim2real", "Value": CHECK}, {"Key": "phase", "Value": phase}]}]


def _holders(ec2, ip: str, want: list) -> list:
    """Allocation ids the caller holds for ``ip``, polled up to 60 s until they equal ``want``."""
    deadline = time.monotonic() + 60
    while True:
        found = ec2.describe_addresses(Filters=[{"Name": "public-ip", "Values": [ip]}])["Addresses"]
        ids = sorted(a["AllocationId"] for a in found)
        if ids == want or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _tagged_set(ec2, want: list) -> list:
    """Every allocation tagged with this check as (id, ip, tags), polled up to 60 s for ``want``."""
    deadline = time.monotonic() + 60
    while True:
        found = ec2.describe_addresses(
            Filters=[{"Name": "tag:sim2real", "Values": [CHECK]}])["Addresses"]
        got = sorted((a["AllocationId"], a["PublicIp"],
                      sorted((t["Key"], t["Value"]) for t in a.get("Tags", []))) for a in found)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AllocateAddress refuses to recover an Elastic IP the caller still holds and allocates nothing;
    once that address is released, the identical request recovers it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing-eips-releasing.html
    """
    ec2 = ctx.client("ec2")
    held = ec2.allocate_address(Domain="vpc", TagSpecifications=_tagged("held"))
    held_id, ip = held["AllocationId"], held["PublicIp"]
    ctx.on_cleanup(lambda aid=held_id: _release(ec2, aid))
    assert held_id.startswith("eipalloc-"), f"allocation id has the wrong shape: {held_id!r}"
    before = _holders(ec2, ip, [held_id])
    assert before == [held_id], f"{ip!r} is held by {before!r}, expected [{held_id!r}]"

    try:
        answer = ec2.allocate_address(Domain="vpc", Address=ip, TagSpecifications=_tagged("again"))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda aid=answer["AllocationId"]: _release(ec2, aid))
        raise AssertionError(f"recovering a held address was accepted: {answer!r}")
    want = ("InvalidAddress.NotFound", f"The Elastic IP address '{ip}' does not exist or is not available.")
    assert got == want, f"recovering a held address: expected {want!r}, got {got!r}"
    holders = _holders(ec2, ip, [held_id])
    assert holders == [held_id], f"after the refusal {ip!r} is held by {holders!r}, not [{held_id!r}]"
    only_held = [(held_id, ip, [("phase", "held"), ("sim2real", CHECK)])]
    tagged = _tagged_set(ec2, only_held)
    assert tagged == only_held, (
        f"after the refusal the tagged allocations are {tagged!r}, expected {only_held!r}"
    )

    ec2.release_address(AllocationId=held_id)
    released = _holders(ec2, ip, [])
    assert released == [], f"{ip!r} is still held by {released!r} after its release"
    recovered = ec2.allocate_address(Domain="vpc", Address=ip, TagSpecifications=_tagged("again"))
    ctx.on_cleanup(lambda aid=recovered["AllocationId"]: _release(ec2, aid))
    assert recovered["PublicIp"] == ip, f"recovered {recovered['PublicIp']!r}, asked for {ip!r}"
    holders = _holders(ec2, ip, [recovered["AllocationId"]])
    assert holders == [recovered["AllocationId"]], (
        f"after recovery {ip!r} is held by {holders!r}, expected [{recovered['AllocationId']!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
