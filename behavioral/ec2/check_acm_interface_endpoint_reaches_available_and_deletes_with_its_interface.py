"""acm-interface-endpoint-reaches-available-and-deletes-with-its-interface."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acm-interface-endpoint-reaches-available-and-deletes-with-its-interface"
GROUP = "vpc-endpoints"
SERVICES = ["ec2"]

_VPCE_ID = re.compile(r"^vpce-[0-9a-f]{8,17}$")
_ENI_ID = re.compile(r"^eni-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")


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


def _endpoint_state(ec2, vpce_id: str):
    """The endpoint's State, or None once it reads not found."""
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return None
        raise
    return found[0]["State"] if found else None


def _wait_endpoint_gone(ec2, ctx, vpce_id: str) -> None:
    """Poll until the endpoint reads deleted or not found; raise naming its last state."""
    deadline = _deadline(ctx, 120)
    while True:
        state = _endpoint_state(ec2, vpce_id)
        if state in (None, "deleted"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {state!r} after its delete; network left in place")
        time.sleep(2)


def _eni_gone(ec2, eni_id: str) -> bool:
    try:
        ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
            return True
        raise
    return False


def _delete_endpoint(ec2, ctx, vpce_id: str, blocked: list) -> None:
    """Wait out pending, delete, and wait until gone; on failure block the network teardown."""
    try:
        deadline = _deadline(ctx, 120)
        while _endpoint_state(ec2, vpce_id) in ("pending", "pendingAcceptance"):
            if time.monotonic() > deadline:
                raise AssertionError("endpoint never left pending before its delete")
            time.sleep(2)
        if _endpoint_state(ec2, vpce_id) not in (None, "deleted", "deleting"):
            ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
        _wait_endpoint_gone(ec2, ctx, vpce_id)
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


def _wait_eni_released(ec2, ctx, eni_id: str) -> None:
    deadline = _deadline(ctx, 120)
    while not _eni_gone(ec2, eni_id):
        if time.monotonic() > deadline:
            raise AssertionError("the endpoint's interface still exists after the delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ACM endpoint service is one amazon-owned Interface service; an interface endpoint for it
    in an own subnet becomes available with one interface there, and its delete removes both.
    """
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.acm"

    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert [d["ServiceName"] for d in details] == [service], (
        f"DescribeVpcEndpointServices returned {[d['ServiceName'] for d in details]!r}"
    )
    detail = details[0]
    assert detail["Owner"] == "amazon", f"the ACM service owner was {detail['Owner']!r}"
    assert [t["ServiceType"] for t in detail["ServiceType"]] == ["Interface"], (
        f"the ACM service types were {detail['ServiceType']!r}"
    )
    zones = sorted(detail["AvailabilityZones"])
    assert zones, f"the ACM service lists no Availability Zones: {detail!r}"

    blocked: list = []
    vpc_name = ctx.unique_name("sim2real-acmep-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16", TagSpecifications=_tag_spec("vpc", vpc_name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), blocked,
                                     "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"VpcId {vpc_id!r} is not a vpc- id"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    available = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = [z for z in zones if z in available]
    assert usable, f"no available zone serves the ACM endpoint service; it lists {zones!r}"
    subnet_name = ctx.unique_name("sim2real-acmep-sn-")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=_tag_spec("subnet", subnet_name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), blocked,
                                     "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"SubnetId {subnet_id!r} is not a subnet- id"

    sg_name = ctx.unique_name("sim2real-acmep-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real acm endpoint", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", sg_name),
    )["GroupId"]
    ctx.on_cleanup(_network_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                                     blocked, "InvalidGroup.NotFound"))
    assert _SG_ID.match(sg_id), f"GroupId {sg_id!r} is not an sg- id"

    ep_name = ctx.unique_name("sim2real-acmep-")
    created = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service,
        SubnetIds=[subnet_id], SecurityGroupIds=[sg_id],
        TagSpecifications=_tag_spec("vpc-endpoint", ep_name),
    )["VpcEndpoint"]
    vpce_id = created["VpcEndpointId"]
    ctx.on_cleanup(lambda v=vpce_id: _delete_endpoint(ec2, ctx, v, blocked))
    assert _VPCE_ID.match(vpce_id), f"VpcEndpointId {vpce_id!r} is not a vpce- id"
    assert created["State"] in ("pending", "available"), (
        f"a new interface endpoint started in {created['State']!r}"
    )

    deadline = _deadline(ctx, 300)
    while True:
        ep = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0]
        if ep["State"] == "available":
            break
        assert ep["State"] == "pending", f"the endpoint moved to {ep['State']!r} instead of available"
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint stayed {ep['State']!r} and never became available")
        time.sleep(2)

    got = (ep["VpcEndpointType"], ep["ServiceName"], ep["VpcId"], ep["SubnetIds"])
    assert got == ("Interface", service, vpc_id, [subnet_id]), f"the endpoint read back as {got!r}"
    assert [g["GroupId"] for g in ep["Groups"]] == [sg_id], f"endpoint groups were {ep['Groups']!r}"
    enis = ep["NetworkInterfaceIds"]
    assert len(enis) == 1 and _ENI_ID.match(enis[0]), f"endpoint interfaces were {enis!r}"
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=enis)["NetworkInterfaces"][0]
    eni_got = (eni["InterfaceType"], eni["SubnetId"], eni["VpcId"],
               [g["GroupId"] for g in eni["Groups"]])
    assert eni_got == ("vpc_endpoint", subnet_id, vpc_id, [sg_id]), (
        f"the endpoint's network interface read back as {eni_got!r}"
    )

    resp = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    assert resp["Unsuccessful"] == [], f"DeleteVpcEndpoints reported {resp['Unsuccessful']!r}"
    _wait_endpoint_gone(ec2, ctx, vpce_id)
    _wait_eni_released(ec2, ctx, enis[0])
    listed = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["VpcEndpoints"]
    live = [(e["VpcEndpointId"], e["State"]) for e in listed if e["State"] != "deleted"]
    assert live == [], f"endpoints still live in the VPC after the delete: {live!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
