"""s3-interface-endpoint-inbound-only-private-dns-without-gateway-endpoint-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-interface-endpoint-inbound-only-private-dns-without-gateway-endpoint-rejected"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]

_VPCE_ID = re.compile(r"^vpce-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
_MSG_HEAD = "To set PrivateDnsOnlyForInboundResolverEndpoint to true, the VPC "
_MSG_TAIL = " must have a Gateway endpoint for the service."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                             {"Key": "sim2real", "Value": CHECK}]}]


def _deadline(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + max(floor_s, (left - 30) if left else floor_s)


def _endpoint(ec2, vpce_id: str):
    """The endpoint as described, or None once it reads not found."""
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return None
        raise
    return found[0] if found else None


def _wait_state(ec2, ctx, vpce_id: str, want: str) -> dict:
    deadline = _deadline(ctx, 300)
    while True:
        ep = _endpoint(ec2, vpce_id)
        assert ep is not None, "the endpoint vanished while waiting for it to become available"
        if ep["State"] == want:
            return ep
        assert ep["State"] == "pending", f"the endpoint moved to {ep['State']!r}, not {want!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint stayed {ep['State']!r}, never {want!r}")
        time.sleep(2)


def _wait_gone(ec2, ctx, vpce_id: str) -> None:
    deadline = _deadline(ctx, 180)
    while True:
        ep = _endpoint(ec2, vpce_id)
        if ep is None or ep["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {ep['State']!r} after its delete")
        time.sleep(2)


def _delete_endpoint(ec2, ctx, vpce_id: str, blocked: list) -> None:
    """Wait out pending, delete, and wait until gone; on failure block the network teardown."""
    try:
        deadline = _deadline(ctx, 180)
        while (ep := _endpoint(ec2, vpce_id)) is not None and ep["State"] == "pending":
            if time.monotonic() > deadline:
                raise AssertionError("endpoint never left pending before its delete")
            time.sleep(2)
        if ep is not None and ep["State"] not in ("deleted", "deleting"):
            ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
        _wait_gone(ec2, ctx, vpce_id)
    except BaseException as exc:
        blocked.append(f"VPC endpoint {vpce_id}: {exc}")
        raise


def _network_teardown(undo, blocked: list, *not_found: str):
    """Delete a network piece only when nothing placed in it failed to tear down."""

    def run_undo() -> None:
        if blocked:
            raise AssertionError(f"network kept because a resource in it remains: {blocked!r}")
        _teardown(undo, *not_found)()

    return run_undo


def _live_endpoints(ec2, vpc_id: str) -> list:
    found = []
    for page in ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        found.extend((e["VpcEndpointId"], e["VpcEndpointType"]) for e in page["VpcEndpoints"]
                     if e["State"] != "deleted")
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An S3 interface endpoint with private DNS refuses inbound-only private DNS while the VPC
    has no S3 gateway endpoint, and accepts and reports the neighbouring value false.
    """
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.s3"
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    kinds = sorted((d["ServiceName"], d["ServiceType"][0]["ServiceType"]) for d in details)
    assert kinds == [(service, "Gateway"), (service, "Interface")], (
        f"S3 should be offered as one gateway and one interface service, got {kinds!r}"
    )
    interface_detail = next(d for d in details if d["ServiceType"][0]["ServiceType"] == "Interface")
    zones = sorted(interface_detail["AvailabilityZones"])

    blocked: list = []
    vpc_name = ctx.unique_name("sim2real-s3dns-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16", TagSpecifications=_tag_spec("vpc", vpc_name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), blocked,
                                     "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"VpcId {vpc_id!r} is not a vpc- id"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    available = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = [z for z in zones if z in available]
    assert usable, f"no available zone serves the S3 endpoint service; it lists {zones!r}"
    subnet_name = ctx.unique_name("sim2real-s3dns-sn-")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=_tag_spec("subnet", subnet_name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), blocked,
                                     "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"SubnetId {subnet_id!r} is not a subnet- id"

    sg_name = ctx.unique_name("sim2real-s3dns-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real s3 interface endpoint", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", sg_name),
    )["GroupId"]
    ctx.on_cleanup(_network_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                                     blocked, "InvalidGroup.NotFound"))
    assert _SG_ID.match(sg_id), f"GroupId {sg_id!r} is not an sg- id"

    def create_interface(inbound_only: bool) -> dict:
        return ec2.create_vpc_endpoint(
            VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service,
            SubnetIds=[subnet_id], SecurityGroupIds=[sg_id], PrivateDnsEnabled=True,
            DnsOptions={"PrivateDnsOnlyForInboundResolverEndpoint": inbound_only},
            TagSpecifications=_tag_spec("vpc-endpoint", ctx.unique_name("sim2real-s3dns-ep-")),
        )["VpcEndpoint"]

    try:
        accepted = create_interface(True)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda v=accepted["VpcEndpointId"]: _delete_endpoint(ec2, ctx, v, blocked))
        raise AssertionError(f"inbound-only private DNS was accepted with no gateway endpoint: "
                             f"{accepted['VpcEndpointId'][:5]}... in {accepted['State']!r}")
    assert err[0] == "InvalidParameter", f"the refusal code was {err[0]!r}"
    msg = err[1]
    assert (msg.startswith(_MSG_HEAD) and msg.endswith(_MSG_TAIL)
            and _VPC_ID.match(msg[len(_MSG_HEAD):-len(_MSG_TAIL)])), (
        f"the refusal message was {msg!r}"
    )
    assert _live_endpoints(ec2, vpc_id) == [], (
        f"the refused request left endpoints: {_live_endpoints(ec2, vpc_id)!r}"
    )

    control = create_interface(False)
    control_id = control["VpcEndpointId"]
    ctx.on_cleanup(lambda v=control_id: _delete_endpoint(ec2, ctx, v, blocked))
    assert _VPCE_ID.match(control_id), f"VpcEndpointId {control_id!r} is not a vpce- id"
    ep = _wait_state(ec2, ctx, control_id, "available")
    got = (ep["VpcEndpointType"], ep["PrivateDnsEnabled"],
           ep["DnsOptions"]["PrivateDnsOnlyForInboundResolverEndpoint"])
    assert got == ("Interface", True, False), f"the control endpoint read back as {got!r}"
    listed = _live_endpoints(ec2, vpc_id)
    assert listed == [(control_id, "Interface")], (
        f"the VPC should hold only the control endpoint, found {len(listed)}: "
        f"{[kind for _, kind in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
