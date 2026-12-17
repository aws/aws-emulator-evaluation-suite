"""network-connection-keeps-a-subnet-and-group-deleted-in-ec2-as-written."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-connection-keeps-a-subnet-and-group-deleted-in-ec2-as-written"
GROUP = "connection-placement"
SERVICES = ["ec2", "glue"]

_VPC_CIDR = "10.78.0.0/16"
_SUBNET_CIDR = "10.78.20.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Glue stores a NETWORK connection's subnet, security group and zone as written without
    consulting EC2, so a placement EC2 has already deleted is accepted and read back unchanged.
    """
    ec2 = ctx.client("ec2")
    glue = ctx.client("glue")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": marker}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id has an unexpected form: {vpc_id!r}"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    zone = zones[-1]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id form: {subnet_id!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-gonegrp-"),
        Description="sim2real deleted placement group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"group id form: {group_id!r}"

    ec2.delete_security_group(GroupId=group_id)
    ec2.delete_subnet(SubnetId=subnet_id)
    code, msg = _refusal(lambda: ec2.describe_subnets(SubnetIds=[subnet_id]))
    assert (code, msg) == (
        "InvalidSubnetID.NotFound", f"The subnet ID '{subnet_id}' does not exist"
    ), f"describing the deleted subnet answered {(code, msg)!r}"
    code, msg = _refusal(lambda: ec2.describe_security_groups(GroupIds=[group_id]))
    assert (code, msg) == (
        "InvalidGroup.NotFound", f"The security group '{group_id}' does not exist"
    ), f"describing the deleted group answered {(code, msg)!r}"

    name = ctx.unique_name("sim2real-xsvc-goneconn-")
    placement = {"SubnetId": subnet_id, "SecurityGroupIdList": [group_id], "AvailabilityZone": zone}
    glue.create_connection(ConnectionInput={
        "Name": name, "ConnectionType": "NETWORK", "ConnectionProperties": {},
        "PhysicalConnectionRequirements": placement,
    })
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_connection(ConnectionName=name), "EntityNotFoundException")
    )

    stored = glue.get_connection(Name=name)["Connection"]
    assert stored["Name"] == name, f"connection read back under {stored['Name']!r}"
    assert stored["ConnectionType"] == "NETWORK", f"type read back {stored['ConnectionType']!r}"
    assert stored.get("PhysicalConnectionRequirements") == placement, (
        f"placement read back {stored.get('PhysicalConnectionRequirements')!r}, sent {placement!r}"
    )

    listed = {
        c["Name"]: c.get("PhysicalConnectionRequirements")
        for page in glue.get_paginator("get_connections").paginate(
            Filter={"ConnectionType": "NETWORK"}
        )
        for c in page["ConnectionList"]
    }
    assert listed.get(name) == placement, (
        f"GetConnections lists the connection with placement {listed.get(name)!r}"
    )

    glue.delete_connection(ConnectionName=name)
    code, msg = _refusal(lambda: glue.get_connection(Name=name))
    assert (code, msg) == (
        "EntityNotFoundException",
        f"Connection with name {name} in account {ctx.account} is not found",
    ), f"reading the deleted connection answered {(code, msg)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
