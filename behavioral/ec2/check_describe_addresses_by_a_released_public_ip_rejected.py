"""describe-addresses-by-a-released-public-ip-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-addresses-by-a-released-public-ip-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

_ALLOCATION = re.compile(r"eipalloc-[0-9a-f]{8,17}")


def _refused(call):
    """``(code, message)`` from the ClientError ``call`` raises; an answer instead raises AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call answered {reply!r}")


def _release_later(ec2, allocation_id):
    def undo() -> None:
        try:
            ec2.release_address(AllocationId=allocation_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
                raise

    return undo


def _new_address(ctx, ec2, label):
    """A tagged VPC Elastic IP whose release is registered as soon as it exists."""
    reply = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )
    allocation_id = reply["AllocationId"]
    ctx.on_cleanup(_release_later(ec2, allocation_id))
    assert _ALLOCATION.fullmatch(allocation_id), f"allocation id shaped {allocation_id!r}"
    public_ip = reply["PublicIp"]
    assert ipaddress.IPv4Address(public_ip).is_global, f"allocated address {public_ip!r} is not a public IPv4"
    return allocation_id, public_ip


def _by_ips(ec2, ips):
    try:
        return {a["PublicIp"]: a["AllocationId"] for a in ec2.describe_addresses(PublicIps=ips)["Addresses"]}
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _wait_for(read, ok, *, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled answer within {budget_s}s; last answer {seen!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an Elastic IP is released, DescribeAddresses by that PublicIps value is refused with
    InvalidAddress.NotFound and the public-ip filter matches nothing, while a held address still describes.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-eipip-")
    held_id, held_ip = _new_address(ctx, ec2, f"{label}-held")
    freed_id, freed_ip = _new_address(ctx, ec2, f"{label}-freed")

    listed = _wait_for(lambda: _by_ips(ec2, [freed_ip]), lambda v: isinstance(v, dict) and bool(v))
    assert listed == {freed_ip: freed_id}, f"the address to release described as {listed!r}"

    ec2.release_address(AllocationId=freed_id)
    # The release settles once a read by the freed IP stops answering a listing.
    _wait_for(lambda: _by_ips(ec2, [freed_ip]), lambda v: not isinstance(v, dict))

    code, message = _refused(lambda: ec2.describe_addresses(PublicIps=[freed_ip]))
    assert (code, message) == ("InvalidAddress.NotFound", f"Address '{freed_ip}' not found."), (
        f"describing the released public IP answered {code!r} {message!r}"
    )

    matched = ec2.describe_addresses(Filters=[{"Name": "public-ip", "Values": [freed_ip]}])["Addresses"]
    assert matched == [], f"the public-ip filter still matched the released address: {matched!r}"

    kept = _by_ips(ec2, [held_ip])
    assert kept == {held_ip: held_id}, f"the held address should still describe by its public IP, got {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
