"""test-connection-on-a-network-connection-rejected-as-not-unified."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-connection-on-a-network-connection-rejected-as-not-unified"
GROUP = "connection-validation"
SERVICES = ["ec2", "glue"]

_VPC_CIDR = "10.77.0.0/16"
_SUBNET_CIDR = "10.77.8.0/24"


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TestConnection refuses a NETWORK connection placed in an EC2 subnet as not a unified one,
    and the connection stays a schema-1 definition with no validation status recorded.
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
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id form: {subnet_id!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-gluenet-"),
        Description="sim2real network connection group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"group id form: {group_id!r}"

    subnet_zone = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["AvailabilityZone"]
    assert subnet_zone == zones[0], f"subnet sits in {subnet_zone!r}, created in {zones[0]!r}"

    name = ctx.unique_name("sim2real-xsvc-netconn-")
    glue.create_connection(ConnectionInput={
        "Name": name,
        "ConnectionType": "NETWORK",
        "ConnectionProperties": {},
        "PhysicalConnectionRequirements": {
            "SubnetId": subnet_id, "SecurityGroupIdList": [group_id],
            "AvailabilityZone": subnet_zone,
        },
    })
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_connection(ConnectionName=name), "EntityNotFoundException")
    )

    before = glue.get_connection(Name=name)["Connection"]
    placement = before.get("PhysicalConnectionRequirements", {})
    assert before["ConnectionType"] == "NETWORK", f"type read back {before['ConnectionType']!r}"
    assert placement.get("SubnetId") == subnet_id, f"subnet read back {placement!r}"
    assert placement.get("SecurityGroupIdList") == [group_id], f"groups read back {placement!r}"
    assert placement.get("AvailabilityZone") == subnet_zone, (
        f"zone read back {placement.get('AvailabilityZone')!r}, the subnet's is {subnet_zone!r}"
    )
    assert before.get("ConnectionSchemaVersion") == 1, (
        f"schema version {before.get('ConnectionSchemaVersion')!r}, expected 1"
    )

    missing = ctx.unique_name("sim2real-xsvc-netconn-absent-")
    code, msg = _refusal(lambda: glue.test_connection(ConnectionName=missing))
    assert (code, msg) == ("EntityNotFoundException", f"Connection with name {missing} in account {ctx.account} is not found"), (
        f"TestConnection on a name never created answered {(code, msg)!r}"
    )

    code, msg = _refusal(lambda: glue.test_connection(ConnectionName=name))
    assert (code, msg) == (
        "ValidationException", "This operation is only supported for the Unified Connections"
    ), f"TestConnection on the NETWORK connection answered {(code, msg)!r}"

    after = glue.get_connection(Name=name)["Connection"]
    recorded = {k: after[k] for k in ("Status", "StatusReason", "LastConnectionValidationTime")
                if k in after}
    assert recorded == {}, f"a refused test still recorded a validation result: {recorded!r}"
    assert after.get("PhysicalConnectionRequirements") == placement, (
        f"placement changed to {after.get('PhysicalConnectionRequirements')!r}"
    )
    assert after["LastUpdatedTime"] == before["LastUpdatedTime"], (
        f"LastUpdatedTime moved from {before['LastUpdatedTime']!r} to {after['LastUpdatedTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
