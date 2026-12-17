"""allocate-address-recovers-a-released-ip-as-a-new-allocation."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-recovers-a-released-ip-as-a-new-allocation"
GROUP = "elastic-ip-recovery"
SERVICES = ["ec2"]

_ALLOCATION_ID = re.compile(r"eipalloc-[0-9a-f]{8,17}")


def _release(ec2, allocation_id: str) -> None:
    """Release ``allocation_id``; an allocation that no longer exists is already done."""
    try:
        ec2.release_address(AllocationId=allocation_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an acceptance raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _eip_tags(phase: str) -> list:
    return [{"ResourceType": "elastic-ip", "Tags": [
        {"Key": "sim2real", "Value": CHECK}, {"Key": "phase", "Value": phase}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Naming a just-released Elastic IP in AllocateAddress's Address recovers that same IP under a
    new allocation ID: the old ID stays gone, and the old tags are not restored.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/WorkWithEIPs.html
    """
    ec2 = ctx.client("ec2")
    first = ec2.allocate_address(Domain="vpc", TagSpecifications=_eip_tags("before-release"))
    first_id, ip = first["AllocationId"], first["PublicIp"]
    ctx.on_cleanup(lambda aid=first_id: _release(ec2, aid))
    assert _ALLOCATION_ID.fullmatch(first_id), f"allocation id has the wrong shape: {first_id!r}"
    assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip), f"PublicIp is not dotted IPv4: {ip!r}"

    ec2.release_address(AllocationId=first_id)
    gone = ("InvalidAllocationID.NotFound", f"The allocation ID '{first_id}' does not exist")
    deadline = time.monotonic() + 60
    while True:
        try:
            ec2.describe_addresses(AllocationIds=[first_id])
        except ClientError as exc:
            after_release = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"allocation {first_id!r} still listed 60 s after its release")
        time.sleep(2)
    assert after_release == gone, f"released allocation: expected {gone!r}, got {after_release!r}"

    recovered = ec2.allocate_address(
        Domain="vpc", Address=ip, TagSpecifications=_eip_tags("recovered")
    )
    recovered_id = recovered["AllocationId"]
    ctx.on_cleanup(lambda aid=recovered_id: _release(ec2, aid))
    assert _ALLOCATION_ID.fullmatch(recovered_id), f"recovered id shape: {recovered_id!r}"
    assert recovered["PublicIp"] == ip, f"recovered {recovered['PublicIp']!r}, asked for {ip!r}"
    assert recovered_id != first_id, f"recovery reused the released allocation id {first_id!r}"

    deadline = time.monotonic() + 60
    while True:
        held = ec2.describe_addresses(Filters=[{"Name": "public-ip", "Values": [ip]}])["Addresses"]
        if held or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert [a["AllocationId"] for a in held] == [recovered_id], (
        f"DescribeAddresses by public-ip lists {[a['AllocationId'] for a in held]!r}, "
        f"expected only the recovered allocation {recovered_id!r}"
    )
    held_tags = {t["Key"]: t["Value"] for t in held[0].get("Tags", [])}
    assert held_tags == {"sim2real": CHECK, "phase": "recovered"}, (
        f"recovered address carries tags {held_tags!r}; only the recovery request's tags expected"
    )

    still_gone = _refusal(lambda: ec2.describe_addresses(AllocationIds=[first_id]))
    assert still_gone == gone, f"old allocation after recovery: expected {gone!r}, got {still_gone!r}"
    stale_release = _refusal(lambda: ec2.release_address(AllocationId=first_id))
    assert stale_release == gone, f"releasing the old id: expected {gone!r}, got {stale_release!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
