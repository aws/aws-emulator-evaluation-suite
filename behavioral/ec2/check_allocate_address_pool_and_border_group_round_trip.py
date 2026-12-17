"""allocate-address-pool-and-border-group-round-trip."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "allocate-address-pool-and-border-group-round-trip"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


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


def _poll(read, ok, what: str, budget_s: float = 120.0):
    """Repeat ``read`` until ``ok`` accepts it; raise with the last value after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    nap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held in {budget_s:.0f}s; last {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An address allocated with Domain vpc, the Region's network border group and the amazon
    pool reads back with those values from DescribeAddresses, by id and through the domain,
    border-group and tag filters, and its public IP is a global unicast IPv4 address.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-eip-nbg-")
    border_group = ctx.region

    made = ec2.allocate_address(
        Domain="vpc",
        NetworkBorderGroup=border_group,
        PublicIpv4Pool="amazon",
        TagSpecifications=[
            {"ResourceType": "elastic-ip", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    )
    alloc_id = made["AllocationId"]
    assert re.fullmatch(r"eipalloc-[0-9a-f]{8,17}", alloc_id), f"unexpected allocation id {alloc_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda a=alloc_id: ec2.release_address(AllocationId=a, NetworkBorderGroup=border_group),
            "InvalidAllocationID.NotFound",
        )
    )
    echoed = {k: made.get(k) for k in ("Domain", "NetworkBorderGroup", "PublicIpv4Pool")}
    want = {"Domain": "vpc", "NetworkBorderGroup": border_group, "PublicIpv4Pool": "amazon"}
    assert echoed == want, f"AllocateAddress answered {echoed!r}, expected {want!r}"

    public_ip = ipaddress.ip_address(made["PublicIp"])
    assert public_ip.version == 4 and public_ip.is_global, (
        f"expected a global IPv4 address, got {made['PublicIp']!r}"
    )

    by_id = ec2.describe_addresses(AllocationIds=[alloc_id])["Addresses"]
    assert len(by_id) == 1, f"expected one address for the allocation id, got {len(by_id)}"
    read = by_id[0]
    read_back = {k: read.get(k) for k in ("Domain", "NetworkBorderGroup", "PublicIpv4Pool")}
    assert read_back == want, f"DescribeAddresses returned {read_back!r}, expected {want!r}"
    assert read.get("PublicIp") == made["PublicIp"], "DescribeAddresses names a different public IP"
    assert "CustomerOwnedIpv4Pool" not in read and "CarrierIp" not in read, (
        f"an amazon-pool address carries no customer-owned pool or carrier IP; got keys {sorted(read)!r}"
    )
    assert "AssociationId" not in read, "a fresh allocation should not be associated"

    filtered = _poll(
        lambda: ec2.describe_addresses(
            Filters=[
                {"Name": "domain", "Values": ["vpc"]},
                {"Name": "network-border-group", "Values": [border_group]},
                {"Name": "tag:sim2real", "Values": [label]},
            ]
        )["Addresses"],
        lambda addrs: len(addrs) > 0,
        "filtered address listing",
    )
    assert [a["AllocationId"] for a in filtered] == [alloc_id], (
        f"the domain, border-group and tag filters should list only this allocation; "
        f"got {len(filtered)} address(es)"
    )

    other_group = ec2.describe_addresses(
        Filters=[
            {"Name": "network-border-group", "Values": [f"{border_group}-lax-1"]},
            {"Name": "tag:sim2real", "Values": [label]},
        ]
    )["Addresses"]
    assert other_group == [], (
        f"a different network-border-group filter should exclude the allocation; got {len(other_group)}"
    )

    other_domain = ec2.describe_addresses(
        Filters=[
            {"Name": "domain", "Values": ["standard"]},
            {"Name": "tag:sim2real", "Values": [label]},
        ]
    )["Addresses"]
    assert other_domain == [], (
        f"the standard-domain filter should exclude the vpc allocation; got {len(other_domain)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
