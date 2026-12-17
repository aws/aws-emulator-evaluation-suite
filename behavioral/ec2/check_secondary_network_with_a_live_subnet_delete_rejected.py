"""secondary-network-with-a-live-subnet-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-network-with-a-live-subnet-delete-rejected"
GROUP = "lifecycle"
SERVICES = ["ec2"]

_NETWORK_CIDR = "100.64.48.0/24"
_SUBNET_CIDR = "100.64.48.16/28"
_SETTLING = ("create-in-progress", "delete-in-progress")
_NETWORK_ID = re.compile(r"sn-[0-9a-f]{17}")
_SUBNET_ID = re.compile(r"ss-[0-9a-f]{17}")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _settle(read, what: str, budget_s: float) -> str:
    """Poll ``read()`` until it leaves the in-progress states; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    state = read()
    while state in _SETTLING:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {state!r} after {budget_s:.0f}s")
        time.sleep(2)
        state = read()
    return state


def _network_state(ec2, network_id: str) -> str:
    found = ec2.describe_secondary_networks(SecondaryNetworkIds=[network_id])["SecondaryNetworks"]
    assert len(found) == 1, f"describing one secondary network returned {len(found)} entries"
    return found[0]["State"]


def _subnet_state(ec2, subnet_id: str) -> str:
    found = ec2.describe_secondary_subnets(SecondarySubnetIds=[subnet_id])["SecondarySubnets"]
    assert len(found) == 1, f"describing one secondary subnet returned {len(found)} entries"
    return found[0]["State"]


def _drop_network(ec2, network_id: str) -> None:
    """Delete the network unless it is already deleting or deleted; a refusal raises."""
    try:
        if _network_state(ec2, network_id).startswith("delete-"):
            return
        ec2.delete_secondary_network(SecondaryNetworkId=network_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSecondaryNetworkId.NotFound":
            raise


def _drop_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet and wait until it is gone, so its network's delete can follow."""
    try:
        if not _subnet_state(ec2, subnet_id).startswith("delete-"):
            ec2.delete_secondary_subnet(SecondarySubnetId=subnet_id)
        _settle(lambda: _subnet_state(ec2, subnet_id), "secondary subnet teardown", 120.0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSecondarySubnetId.NotFound":
            raise


def _subnet_in(ctx, ec2, network_id: str, name: str) -> dict:
    """Create a subnet in ``network_id``; one that is created anyway is torn down with the rest."""
    made = ec2.create_secondary_subnet(
        SecondaryNetworkId=network_id, Ipv4CidrBlock=_SUBNET_CIDR, AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=_tagged("secondary-subnet", name),
    )["SecondarySubnet"]
    ctx.on_cleanup(lambda sid=made["SecondarySubnetId"]: _drop_subnet(ec2, sid))
    return made


def _usable_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    return zones[0]


def _tagged(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary network that still holds a live secondary subnet refuses DeleteSecondaryNetwork and
    stays create-complete; once the subnet is deleted the network deletes through to delete-complete,
    and a new subnet in the deleted network is refused as not found.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-snet-")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left / 4))

    network_id = ec2.create_secondary_network(
        Ipv4CidrBlock=_NETWORK_CIDR, NetworkType="rdma",
        TagSpecifications=_tagged("secondary-network", name),
    )["SecondaryNetwork"]["SecondaryNetworkId"]
    ctx.on_cleanup(lambda nid=network_id: _drop_network(ec2, nid))
    assert _NETWORK_ID.fullmatch(network_id), f"CreateSecondaryNetwork returned id {network_id!r}"
    state = _settle(lambda: _network_state(ec2, network_id), "secondary network", budget)
    assert state == "create-complete", f"the new secondary network settled in {state!r}"

    subnet_id = ec2.create_secondary_subnet(
        SecondaryNetworkId=network_id, Ipv4CidrBlock=_SUBNET_CIDR, AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=_tagged("secondary-subnet", name),
    )["SecondarySubnet"]["SecondarySubnetId"]
    ctx.on_cleanup(lambda sid=subnet_id: _drop_subnet(ec2, sid))
    assert _SUBNET_ID.fullmatch(subnet_id), f"CreateSecondarySubnet returned id {subnet_id!r}"
    state = _settle(lambda: _subnet_state(ec2, subnet_id), "secondary subnet", budget)
    assert state == "create-complete", f"the new secondary subnet settled in {state!r}"

    got = _refusal(lambda: ec2.delete_secondary_network(SecondaryNetworkId=network_id))
    assert got == ("DependencyViolation", f"Secondary network has a dependent secondary subnet '{subnet_id}'."), (
        f"deleting a secondary network that holds a live subnet was refused with {got!r}"
    )
    state = _network_state(ec2, network_id)
    assert state == "create-complete", f"the refused delete left the secondary network {state!r}"
    state = _subnet_state(ec2, subnet_id)
    assert state == "create-complete", f"the refused network delete left its subnet {state!r}"

    ec2.delete_secondary_subnet(SecondarySubnetId=subnet_id)
    state = _settle(lambda: _subnet_state(ec2, subnet_id), "secondary subnet delete", budget)
    assert state == "delete-complete", f"the deleted secondary subnet settled in {state!r}"

    answer = ec2.delete_secondary_network(SecondaryNetworkId=network_id)["SecondaryNetwork"]
    assert answer["SecondaryNetworkId"] == network_id, "DeleteSecondaryNetwork answered for another network"
    state = _settle(lambda: _network_state(ec2, network_id), "secondary network delete", budget)
    assert state == "delete-complete", f"the emptied secondary network settled in {state!r}"
    deleted = [
        n["SecondaryNetworkId"]
        for page in ec2.get_paginator("describe_secondary_networks").paginate(
            Filters=[{"Name": "state", "Values": ["delete-complete"]}, {"Name": "tag:sim2real", "Values": [name]}]
        )
        for n in page["SecondaryNetworks"]
    ]
    assert deleted == [network_id], f"the delete-complete state filter matched {len(deleted)} of this run's networks"

    got = _refusal(lambda: _subnet_in(ctx, ec2, network_id, name))
    assert got == ("InvalidSecondaryNetworkId.NotFound", f"The secondary-network ID '{network_id}' does not exist"), (
        f"a subnet in the deleted secondary network was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
