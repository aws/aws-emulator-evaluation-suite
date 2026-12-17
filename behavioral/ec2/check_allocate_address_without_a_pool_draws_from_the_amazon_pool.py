"""allocate-address-without-a-pool-draws-from-the-amazon-pool."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-without-a-pool-draws-from-the-amazon-pool"
GROUP = "elastic-ip-pools"
SERVICES = ["ec2"]


def _release(ec2, allocation_id: str) -> None:
    """Release ``allocation_id``; an allocation that no longer exists is already done."""
    try:
        ec2.release_address(AllocationId=allocation_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAllocationID.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Elastic IP allocated with no pool comes from Amazon's pool: AllocateAddress and a
    DescribeAddresses read in the Region's border group both report PublicIpv4Pool 'amazon'.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AllocateAddress.html
    """
    ec2 = ctx.client("ec2")
    made = ec2.allocate_address(
        Domain="vpc",
        TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": [
            {"Key": "sim2real", "Value": CHECK}]}],
    )
    allocation_id, ip = made["AllocationId"], made["PublicIp"]
    ctx.on_cleanup(lambda aid=allocation_id: _release(ec2, aid))
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", allocation_id), f"id shape: {allocation_id!r}"
    assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip), f"PublicIp is not dotted IPv4: {ip!r}"
    answered = (made.get("PublicIpv4Pool"), made.get("NetworkBorderGroup"), made.get("Domain"))
    assert answered == ("amazon", ctx.region, "vpc"), (
        f"AllocateAddress answered (pool, border group, domain) {answered!r}, "
        f"expected ('amazon', {ctx.region!r}, 'vpc')"
    )

    def read_back() -> list:
        found = ec2.describe_addresses(Filters=[
            {"Name": "network-border-group", "Values": [ctx.region]},
            {"Name": "public-ip", "Values": [ip]},
        ])["Addresses"]
        return [(a["AllocationId"], a["PublicIp"], a.get("PublicIpv4Pool")) for a in found]

    deadline = time.monotonic() + 60
    while True:
        read = read_back()
        if read:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeAddresses never listed {ip!r} in 60 s")
        time.sleep(2)
    assert read == [(allocation_id, ip, "amazon")], (
        f"DescribeAddresses in border group {ctx.region!r} read {read!r}, "
        f"expected [({allocation_id!r}, {ip!r}, 'amazon')]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
