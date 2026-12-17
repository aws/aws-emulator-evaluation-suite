"""associate-address-by-instance-id-with-two-interfaces-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-address-by-instance-id-with-two-interfaces-rejected"
GROUP = "elastic-ip"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_VPC_CIDR = "10.84.0.0/16"
_SUBNET_CIDR = "10.84.3.0/24"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) the call is refused with; a call that succeeds raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _shaped(value: str, prefix: str) -> str:
    """The id, once it is the prefix followed by lowercase hex."""
    assert re.fullmatch(rf"{prefix}[0-9a-f]+", value or ""), (
        f"expected an id of the form {prefix}<hex>, got one of {len(value or '')} characters "
        f"starting {(value or '')[:len(prefix)]!r}"
    )
    return value


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + cap


def _wait_for(ctx, read, done, what: str, cap_s: float = 600.0):
    """Poll ``read()`` until ``done(value)``; raises naming the last value at the deadline."""
    end = _deadline(ctx, cap_s)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _zone_offering(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _drop_gateway(ec2, igw_id: str, vpc_id: str) -> None:
    _teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
    )()
    _teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
        "InvalidInternetGatewayID.NotFound",
    )()


def _drop_subnet(ctx, ec2, subnet_id: str) -> None:
    """Delete the subnet once a terminated instance has released every interface in it."""
    _wait_for(
        ctx,
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"],
        lambda enis: not enis,
        f"the interfaces in subnet {subnet_id} to be released",
        cap_s=300.0,
    )
    _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")()


def _terminate(ctx, ec2, instance_id: str) -> None:
    _teardown(
        lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
        "InvalidInstanceID.NotFound",
    )()
    _wait_for(
        ctx,
        lambda: _instance(ec2, instance_id),
        lambda i: i is None or i["State"]["Name"] == "terminated",
        f"instance {instance_id} to terminate",
        cap_s=300.0,
    )


def _release(ec2, allocation_id: str) -> None:
    addr = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    if addr and addr[0].get("AssociationId"):
        _teardown(
            lambda: ec2.disassociate_address(AssociationId=addr[0]["AssociationId"]),
            "InvalidAssociationID.NotFound",
        )()
    _teardown(
        lambda: ec2.release_address(AllocationId=allocation_id),
        "InvalidAllocationID.NotFound",
    )()


def _instance(ec2, instance_id: str) -> dict | None:
    """The instance, or None while a new id is not yet visible to DescribeInstances."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0][
            "Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _address(ec2, allocation_id: str) -> dict:
    return ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"][0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateAddress by InstanceId on an instance with two interfaces is refused as
    InvalidInstanceID and maps nothing; naming an interface works, and so does the instance once
    it is back to one interface.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eip2eni-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", name)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ec2, igw_id, vpc_id))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=_zone_offering(ec2),
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, ec2, subnet_id))

    instance = ec2.run_instances(
        ImageId=_amazon_linux_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": subnet_id, "DeleteOnTermination": True},
            {"DeviceIndex": 1, "SubnetId": subnet_id, "DeleteOnTermination": True},
        ],
        TagSpecifications=_tag_spec("instance", name) + _tag_spec("network-interface", name)
        + _tag_spec("volume", name),
    )["Instances"][0]
    instance_id = _shaped(instance["InstanceId"], "i-")
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))

    running = _wait_for(
        ctx,
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "running",
        f"instance {instance_id} to reach running",
    )
    by_index = {e["Attachment"]["DeviceIndex"]: e for e in running["NetworkInterfaces"]}
    assert sorted(by_index) == [0, 1], (
        f"the instance should hold interfaces at device index 0 and 1, got {sorted(by_index)!r}"
    )
    primary_eni = _shaped(by_index[0]["NetworkInterfaceId"], "eni-")
    second_eni = _shaped(by_index[1]["NetworkInterfaceId"], "eni-")

    allocation_id = _shaped(ec2.allocate_address(
        Domain="vpc", TagSpecifications=_tag_spec("elastic-ip", name)
    )["AllocationId"], "eipalloc-")
    ctx.on_cleanup(lambda: _release(ec2, allocation_id))

    code, message = _refusal(
        lambda: ec2.associate_address(AllocationId=allocation_id, InstanceId=instance_id)
    )
    assert (code, message) == (
        "InvalidInstanceID",
        f"There are multiple interfaces attached to instance '{instance_id}'. "
        "Please specify an interface ID for the operation instead.",
    ), f"associating by instance id with two interfaces gave {code!r}: {message!r}"
    unmapped = _address(ec2, allocation_id)
    assert "AssociationId" not in unmapped and "InstanceId" not in unmapped, (
        f"the refused association still mapped the address: {unmapped!r}"
    )

    assoc = _shaped(ec2.associate_address(
        AllocationId=allocation_id, NetworkInterfaceId=second_eni)["AssociationId"], "eipassoc-")
    mapped = _address(ec2, allocation_id)
    assert (mapped.get("AssociationId"), mapped.get("NetworkInterfaceId"),
            mapped.get("InstanceId")) == (assoc, second_eni, instance_id), (
        f"naming the second interface should map the address to it and its instance: {mapped!r}"
    )
    ec2.disassociate_address(AssociationId=assoc)
    _wait_for(ctx, lambda: _address(ec2, allocation_id),
              lambda a: "AssociationId" not in a, "the address to be disassociated")

    attachment = by_index[1]["Attachment"]["AttachmentId"]
    ec2.detach_network_interface(AttachmentId=attachment)
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=second_eni),
        "InvalidNetworkInterfaceID.NotFound",
    ))
    _wait_for(
        ctx,
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[second_eni])[
            "NetworkInterfaces"][0]["Status"],
        lambda s: s == "available",
        f"interface {second_eni} to detach",
    )

    restored = _shaped(ec2.associate_address(
        AllocationId=allocation_id, InstanceId=instance_id)["AssociationId"], "eipassoc-")
    remapped = _address(ec2, allocation_id)
    assert (remapped.get("AssociationId"), remapped.get("NetworkInterfaceId"),
            remapped.get("InstanceId")) == (restored, primary_eni, instance_id), (
        f"with one interface left the instance id should map to its primary interface: {remapped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
