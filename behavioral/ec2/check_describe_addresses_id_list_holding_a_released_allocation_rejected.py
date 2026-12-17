"""describe-addresses-id-list-holding-a-released-allocation-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-addresses-id-list-holding-a-released-allocation-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

_ALLOC_ID = re.compile(r"eipalloc-[0-9a-f]{8,17}")


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _releaser(ec2, allocation_id):
    def release() -> None:
        try:
            ec2.release_address(AllocationId=allocation_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
                raise

    return release


def _allocate(ctx, ec2, label):
    """Allocate one tagged VPC address and register its release at once."""
    answer = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{
            "ResourceType": "elastic-ip",
            "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}],
        }],
    )
    allocation_id = answer["AllocationId"]
    ctx.on_cleanup(_releaser(ec2, allocation_id))
    assert _ALLOC_ID.fullmatch(allocation_id), f"allocation id has an unexpected form: {allocation_id!r}"
    ipaddress.IPv4Address(answer["PublicIp"])
    return allocation_id, answer["PublicIp"]


def _until(read, done, *, budget_s=90.0, pause_s=2.0):
    """Repeat ``read()`` until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)


def _ids_or_code(ec2, ids):
    try:
        return {a["AllocationId"]: a["PublicIp"] for a in ec2.describe_addresses(AllocationIds=ids)["Addresses"]}
    except ClientError as exc:
        return exc.response["Error"]["Code"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAddresses refuses a whole AllocationIds list with InvalidAllocationID.NotFound when one id
    was released, returning no partial result, while the allocation-id filter answers the live one alone.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-eiplist-")
    kept_id, kept_ip = _allocate(ctx, ec2, f"{label}-kept")
    gone_id, gone_ip = _allocate(ctx, ec2, f"{label}-gone")

    both = _until(lambda: _ids_or_code(ec2, [kept_id, gone_id]), lambda v: isinstance(v, dict) and len(v) == 2)
    assert both == {kept_id: kept_ip, gone_id: gone_ip}, (
        f"both live addresses were expected by id with their public IPs, got {both!r}"
    )

    ec2.release_address(AllocationId=gone_id)
    alone = _until(lambda: _ids_or_code(ec2, [gone_id]), lambda v: v == "InvalidAllocationID.NotFound")
    assert alone == "InvalidAllocationID.NotFound", f"the released id alone answered {alone!r}"

    code, message = _refusal(lambda: ec2.describe_addresses(AllocationIds=[kept_id, gone_id]))
    assert (code, message) == ("InvalidAllocationID.NotFound", f"The allocation ID '{gone_id}' does not exist"), (
        f"a list holding one released id answered {code!r} {message!r}"
    )

    filtered = ec2.describe_addresses(Filters=[{"Name": "allocation-id", "Values": [kept_id, gone_id]}])
    found = {a["AllocationId"]: a["PublicIp"] for a in filtered["Addresses"]}
    assert found == {kept_id: kept_ip}, (
        f"the allocation-id filter over the live and the released id should match the live one only, got {found!r}"
    )

    control = ec2.describe_addresses(AllocationIds=[kept_id])["Addresses"]
    assert [(a["AllocationId"], a["PublicIp"]) for a in control] == [(kept_id, kept_ip)], (
        f"the live id alone should still describe, got {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
