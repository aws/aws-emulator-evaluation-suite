"""spot-request-network-interfaces-with-top-level-subnet-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-request-network-interfaces-with-top-level-subnet-rejected"
GROUP = "spot"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_SIR_ID = re.compile(r"^sir-[0-9a-z]{8,12}$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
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


def _request(ec2, sir_id: str) -> dict:
    return ec2.describe_spot_instance_requests(SpotInstanceRequestIds=[sir_id])[
        "SpotInstanceRequests"][0]


def _terminate(ec2, ctx, instance_id: str) -> None:
    """Terminate the instance and wait until it reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = _deadline(ctx, 300)
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = res[0]["Instances"][0]["State"]["Name"] if res else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"spot instance still {state!r} after termination")
        time.sleep(2)


def _cancel_and_terminate(ec2, ctx, sir_id: str, blocked: list) -> None:
    """Cancel the request, then terminate whatever instance it launched; block the network on
    failure."""
    try:
        try:
            ec2.cancel_spot_instance_requests(SpotInstanceRequestIds=[sir_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSpotInstanceRequestID.NotFound":
                raise
            return
        instance_id = _request(ec2, sir_id).get("InstanceId")
        if instance_id:
            _terminate(ec2, ctx, instance_id)
    except BaseException as exc:
        blocked.append(f"spot request {sir_id}: {exc}")
        raise


def _network_teardown(undo, blocked: list, *not_found: str):
    """Delete a network piece only when nothing placed in it failed to tear down."""

    def run_undo() -> None:
        if blocked:
            raise AssertionError(f"network kept because a resource in it remains: {blocked!r}")
        _teardown(undo, *not_found)()

    return run_undo


def _requests_in_subnet(ec2, subnet_id: str) -> list:
    found = []
    for page in ec2.get_paginator("describe_spot_instance_requests").paginate(
        Filters=[{"Name": "network-interface.subnet-id", "Values": [subnet_id]}]
    ):
        found.extend(r["SpotInstanceRequestId"] for r in page["SpotInstanceRequests"])
    return sorted(found)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A one-time Spot request with a private network interface in an own subnet is fulfilled
    on that interface, while adding a top-level SubnetId beside NetworkInterfaces is refused.
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"

    blocked: list = []
    vpc_name = ctx.unique_name("sim2real-spotni-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16", TagSpecifications=_tag_spec("vpc", vpc_name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), blocked,
                                     "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"VpcId {vpc_id!r} is not a vpc- id"

    subnet_name = ctx.unique_name("sim2real-spotni-sn-")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=_tag_spec("subnet", subnet_name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), blocked,
                                     "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(subnet_id), f"SubnetId {subnet_id!r} is not a subnet- id"

    sg_name = ctx.unique_name("sim2real-spotni-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real spot network interface", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", sg_name),
    )["GroupId"]
    ctx.on_cleanup(_network_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                                     blocked, "InvalidGroup.NotFound"))
    assert _SG_ID.match(sg_id), f"GroupId {sg_id!r} is not an sg- id"

    interface = {"DeviceIndex": 0, "SubnetId": subnet_id, "AssociatePublicIpAddress": False,
                 "Groups": [sg_id], "DeleteOnTermination": True}

    def request(spec: dict) -> dict:
        return ec2.request_spot_instances(
            InstanceCount=1, Type="one-time", LaunchSpecification=spec,
            TagSpecifications=_tag_spec("spot-instances-request",
                                        ctx.unique_name("sim2real-spotni-req-")),
        )["SpotInstanceRequests"][0]

    spec = {"ImageId": ami, "InstanceType": _INSTANCE_TYPE, "NetworkInterfaces": [interface]}
    created = request(spec)
    sir_id = created["SpotInstanceRequestId"]
    ctx.on_cleanup(lambda s=sir_id: _cancel_and_terminate(ec2, ctx, s, blocked))
    assert _SIR_ID.match(sir_id), f"SpotInstanceRequestId {sir_id!r} is not a sir- id"
    assert created["Type"] == "one-time", f"the new request's Type was {created['Type']!r}"
    assert created["State"] in ("open", "active"), f"the new request was {created['State']!r}"

    deadline = _deadline(ctx, 300)
    while True:
        try:
            req = _request(ec2, sir_id)
        except ClientError as exc:
            # A new request can read not found until it propagates.
            if exc.response["Error"]["Code"] != "InvalidSpotInstanceRequestID.NotFound":
                raise
            req = {"State": "open", "Status": {"Code": "not-yet-visible"}}
        if req["State"] == "active" and req.get("InstanceId"):
            break
        assert req["State"] == "open", (
            f"the request went {req['State']!r} ({req['Status']['Code']!r}) instead of active"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"the request stayed open: {req['Status']['Code']!r}")
        time.sleep(2)
    instance_id = req["InstanceId"]
    assert _INSTANCE_ID.match(instance_id), f"InstanceId {instance_id!r} is not an i- id"
    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert req["Status"]["Code"] == "fulfilled", f"an active request's status was {req['Status']!r}"

    nis = req["LaunchSpecification"]["NetworkInterfaces"]
    assert nis == [{"DeviceIndex": 0, "SubnetId": subnet_id, "AssociatePublicIpAddress": False,
                    "DeleteOnTermination": True}], f"the request reports interfaces {nis!r}"
    spec_groups = [g["GroupId"] for g in req["LaunchSpecification"].get("SecurityGroups", [])]
    assert spec_groups == [sg_id], (
        f"the request's launch specification reports groups {req['LaunchSpecification']!r}"
    )

    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    inst_got = (inst["InstanceLifecycle"], inst["SpotInstanceRequestId"], inst["SubnetId"],
                inst["VpcId"], [g["GroupId"] for g in inst["SecurityGroups"]],
                "PublicIpAddress" in inst)
    assert inst_got == ("spot", sir_id, subnet_id, vpc_id, [sg_id], False), (
        f"the launched instance read back as {inst_got!r}"
    )
    primary = [n for n in inst["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0]
    assert len(primary) == 1 and primary[0]["SubnetId"] == subnet_id, (
        f"the instance's primary interface was {primary!r}"
    )
    assert "Association" not in primary[0], f"the primary interface has a public IP: {primary!r}"

    try:
        accepted = request({**spec, "SubnetId": subnet_id})
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda s=accepted["SpotInstanceRequestId"]:
                       _cancel_and_terminate(ec2, ctx, s, blocked))
        raise AssertionError(f"NetworkInterfaces with a top-level SubnetId was accepted in "
                             f"{accepted['State']!r}")
    assert err == (
        "InvalidParameterCombination",
        "Network interfaces and an instance-level subnet ID may not be specified on the same "
        "request",
    ), f"the refusal was {err!r}"
    assert _requests_in_subnet(ec2, subnet_id) == [sir_id], (
        f"spot requests in the subnet after the refusal: {len(_requests_in_subnet(ec2, subnet_id))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
