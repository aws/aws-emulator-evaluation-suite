"""rdma-secondary-network-availability-zone-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rdma-secondary-network-availability-zone-id-rejected"
GROUP = "secondary-network"
SERVICES = ["ec2"]

_CIDR = "100.64.40.0/24"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(ec2, marker):
    """Every secondary network carrying this run's tag, deleted ones excluded."""
    nets = []
    token = None
    while True:
        kwargs = {"Filters": [{"Name": "tag:sim2real", "Values": [marker]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_secondary_networks(**kwargs)
        nets.extend(n for n in page["SecondaryNetworks"] if not n["State"].startswith("delete"))
        token = page.get("NextToken")
        if not token:
            return nets


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSecondaryNetwork refuses AvailabilityZoneId on an rdma network and creates nothing;
    the same request without it creates the network, which reads back with its CIDR, type and tag.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-secnet-azid-")
    tag_spec = [{"ResourceType": "secondary-network", "Tags": [{"Key": "sim2real", "Value": marker}]}]
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    assert zones, "the region lists no available availability zone"
    zone_id = sorted(z["ZoneId"] for z in zones)[0]

    # Created only if the refusal is not honoured; its cleanup is registered before any assert.
    try:
        accepted = ec2.create_secondary_network(
            NetworkType="rdma", Ipv4CidrBlock=_CIDR, AvailabilityZoneId=zone_id, TagSpecifications=tag_spec
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray = accepted["SecondaryNetwork"]["SecondaryNetworkId"]
        ctx.on_cleanup(
            _teardown(
                lambda: ec2.delete_secondary_network(SecondaryNetworkId=stray),
                "InvalidSecondaryNetworkId.NotFound",
            )
        )
        raise AssertionError(f"an rdma network with AvailabilityZoneId was created: {accepted!r}")
    assert refused == (
        "InvalidParameterValue",
        "The parameter: 'AvailabilityZoneId' is not supported for NetworkType: 'rdma'",
    ), f"AvailabilityZoneId on an rdma network was answered {refused!r}"

    net = ec2.create_secondary_network(NetworkType="rdma", Ipv4CidrBlock=_CIDR, TagSpecifications=tag_spec)[
        "SecondaryNetwork"
    ]
    net_id = net["SecondaryNetworkId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_secondary_network(SecondaryNetworkId=net_id),
            "InvalidSecondaryNetworkId.NotFound",
        )
    )
    assert re.fullmatch(r"sn-[0-9a-f]+", net_id), f"SecondaryNetworkId has the form {net_id[:3]!r}..."

    deadline = time.monotonic() + 180
    while True:
        listed = _tagged(ec2, marker)
        states = [n["State"] for n in listed if n["SecondaryNetworkId"] == net_id]
        if states == ["create-complete"]:
            break
        if states == ["create-failed"]:
            raise AssertionError("the accepted network reached create-failed")
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted network never reached create-complete; last states {states!r}")
        time.sleep(2)
    # Once the accepted network is complete, the run's tag lists it alone: the refused create made nothing.
    others = [n["SecondaryNetworkId"] for n in listed if n["SecondaryNetworkId"] != net_id]
    assert len(listed) == 1 and not others, (
        f"the tag lists {len(listed)} networks, {len(others)} besides the accepted one"
    )
    read = listed[0]
    assert read["Type"] == "rdma", f"Type read back as {read.get('Type')!r}"
    blocks = [b.get("CidrBlock") for b in read.get("Ipv4CidrBlockAssociations", [])]
    assert blocks == [_CIDR], f"the network's CIDR blocks read back as {blocks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
