"""associate-address-without-reassociation-flag-moves-eip-between-instances."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'associate-address-without-reassociation-flag-moves-eip-between-instances'
GROUP = 'elastic-ip'
SERVICES = ['ec2']

_TYPE = "t3.nano"
_AMI_PARAM = "/aws/service/debian/release/12/latest/amd64"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string fully matching ``pattern``; otherwise fail naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not shaped like {pattern}: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 'n/a'}"
    )
    return value


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + cap


def _tags(kind: str, value: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": value},
                                            {"Key": "Name", "Value": value}]}]


def _zone(ec2) -> str:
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
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _instance(ec2, instance_id: str) -> dict | None:
    try:
        rows = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # A fresh instance id can be unknown to reads for a moment.
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    return rows[0]["Instances"][0] if rows else None


def _terminate(ctx, ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    end = _deadline(ctx, 600.0)
    while True:
        inst = _instance(ec2, instance_id)
        state = inst["State"]["Name"] if inst else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > end:
            raise AssertionError(f"{instance_id} still {state!r} after terminate")
        time.sleep(2)


def _release(ec2, allocation_id: str) -> None:
    rows = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
    if rows and rows[0].get("AssociationId"):
        ec2.disassociate_address(AssociationId=rows[0]["AssociationId"])
    ec2.release_address(AllocationId=allocation_id)


def _launch_running(ctx, ec2, image_id: str, subnet_id: str, tag_value: str) -> str:
    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tags("instance", tag_value),
    )["Instances"]
    for row in launched:
        ctx.on_cleanup(_teardown(lambda iid=row["InstanceId"]: _terminate(ctx, ec2, iid),
                                 "InvalidInstanceID.NotFound"))
    assert len(launched) == 1, f"RunInstances with MaxCount 1 launched {len(launched)} instances"
    instance_id = _shaped(launched[0]["InstanceId"], r"i-[0-9a-f]{8,17}",
                          "the InstanceId RunInstances returned")
    end = _deadline(ctx, 600.0)
    while True:
        inst = _instance(ec2, instance_id)
        state = inst["State"]["Name"] if inst else None
        if state == "running":
            return instance_id
        if time.monotonic() > end:
            raise AssertionError(f"{instance_id} never reached running; last state {state!r}")
        time.sleep(2)


def _address_until(ctx, ec2, allocation_id: str, done, what: str) -> dict:
    end = _deadline(ctx, 120.0)
    while True:
        rows = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"]
        assert len(rows) == 1, f"DescribeAddresses for the allocation returned {rows!r}"
        if done(rows[0]):
            return rows[0]
        if time.monotonic() > end:
            raise AssertionError(f"address never showed {what}; last row {rows[0]!r}")
        time.sleep(2)


def _eni_public_ip(ec2, instance_id: str) -> str | None:
    inst = _instance(ec2, instance_id)
    assert inst is not None, f"{instance_id} no longer describes"
    enis = inst["NetworkInterfaces"]
    assert len(enis) == 1, f"{instance_id} has {len(enis)} network interfaces, expected 1"
    return (enis[0].get("Association") or {}).get("PublicIp")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AssociateAddress with no AllowReassociation moves an Elastic IP from one instance to another:
    the first instance loses it, the address stays allocated, and the old association id is dead.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    """
    ec2 = ctx.client("ec2")
    tag_value = ctx.unique_name("sim2real-eipmove-")

    image_id = _shaped(ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"],
                       r"ami-[0-9a-f]{8,17}", f"the image id parameter {_AMI_PARAM} holds")
    zone = _zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16",
                            TagSpecifications=_tags("vpc", tag_value))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the VpcId CreateVpc returned")
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_tags("internet-gateway", tag_value)
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    _shaped(igw_id, r"igw-[0-9a-f]{8,17}", "the InternetGatewayId CreateInternetGateway returned")
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zone,
                                  TagSpecifications=_tags("subnet", tag_value))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the SubnetId CreateSubnet returned")

    alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_tags("elastic-ip", tag_value))
    allocation_id, eip = alloc["AllocationId"], alloc["PublicIp"]
    ctx.on_cleanup(_teardown(lambda: _release(ec2, allocation_id),
                             "InvalidAllocationID.NotFound"))
    _shaped(allocation_id, r"eipalloc-[0-9a-f]{8,17}", "the AllocationId AllocateAddress returned")
    _shaped(eip, r"[0-9]{1,3}(\.[0-9]{1,3}){3}", "the PublicIp AllocateAddress returned")
    assert ipaddress.IPv4Address(eip).is_global, "the allocated Elastic IP is not a public address"

    first = _launch_running(ctx, ec2, image_id, subnet_id, tag_value)
    second = _launch_running(ctx, ec2, image_id, subnet_id, tag_value)
    assert second != first, "the second RunInstances returned the first instance's id"

    first_assoc = _shaped(
        ec2.associate_address(AllocationId=allocation_id, InstanceId=first)["AssociationId"],
        r"eipassoc-[0-9a-f]{8,17}", "the AssociationId of the first AssociateAddress")
    _address_until(ctx, ec2, allocation_id, lambda a: a.get("InstanceId") == first,
                   f"an association with the first instance {first}")
    end = _deadline(ctx, 120.0)
    while (first_held := _eni_public_ip(ec2, first)) != eip:
        if time.monotonic() > end:
            raise AssertionError(
                f"the first instance's interface carries {first_held!r}, not the Elastic IP {eip}"
            )
        time.sleep(2)

    second_assoc = _shaped(
        ec2.associate_address(AllocationId=allocation_id, InstanceId=second)["AssociationId"],
        r"eipassoc-[0-9a-f]{8,17}", "the AssociationId of the second AssociateAddress")
    assert second_assoc != first_assoc, (
        "moving the address to the second instance returned the first association id again"
    )
    row = _address_until(ctx, ec2, allocation_id, lambda a: a.get("InstanceId") == second,
                         f"an association with the second instance {second}")
    assert row.get("AssociationId") == second_assoc, (
        f"the address reports association {row.get('AssociationId')!r}, expected the one the "
        f"second AssociateAddress returned"
    )
    assert row.get("PublicIp") == eip, f"the allocation now reports {row.get('PublicIp')!r}"
    assert _eni_public_ip(ec2, second) == eip, (
        f"the second instance's interface does not carry the Elastic IP {eip}"
    )
    first_ip = _eni_public_ip(ec2, first)
    assert first_ip is None, (
        f"the first instance's interface still carries public address {first_ip!r} after the move"
    )

    # The superseded association id no longer names anything.
    code, message = _error(lambda: ec2.disassociate_address(AssociationId=first_assoc))
    assert code == "InvalidAssociationID.NotFound", (
        f"disassociating the superseded association id gave code {code!r}"
    )
    assert message == f"The association ID '{first_assoc}' does not exist", (
        f"disassociating the superseded association id gave message {message!r}"
    )
    kept = _address_until(ctx, ec2, allocation_id, lambda a: True, "a row")
    assert kept.get("AssociationId") == second_assoc, (
        f"the refused disassociation changed the address's association to "
        f"{kept.get('AssociationId')!r}"
    )

    ec2.disassociate_address(AssociationId=second_assoc)
    freed = _address_until(ctx, ec2, allocation_id, lambda a: not a.get("AssociationId"),
                           "no association after disassociating the live association id")
    assert freed.get("PublicIp") == eip and not freed.get("InstanceId"), (
        f"after disassociation the allocation reads {freed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
