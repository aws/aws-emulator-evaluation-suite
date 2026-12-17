"""http-tokens-filter-follows-a-metadata-options-change."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-tokens-filter-follows-a-metadata-options-change"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _spec(name: str, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}]


def _wait(read, ok, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _state(ec2, instance_id: str) -> str:
    """The instance's state name; an id not yet visible to DescribeInstances reads as pending."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return "pending"
    return reservations[0]["Instances"][0]["State"]["Name"]


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    _wait(lambda: _state(ec2, instance_id), lambda s: s == "terminated", "the instance to terminate", 400.0)


def _matches(ec2, subnet_id: str) -> dict:
    """The instance ids the http-tokens filter selects in the subnet, per filter value."""
    out = {}
    for value in ("optional", "required"):
        pages = ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "metadata-options.http-tokens", "Values": [value]},
                     {"Name": "subnet-id", "Values": [subnet_id]}]
        )
        out[value] = sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After ModifyInstanceMetadataOptions sets HttpTokens to required, the metadata-options.http-tokens
    filter selects the instance under required and no longer under optional.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceMetadataOptions.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-imdsmod-")
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE!r}"
    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the public image parameter must hold an ami- id, got {image_id!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.194.0.0/16", TagSpecifications=_spec(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc must return a vpc- id, got {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.194.8.0/24", AvailabilityZone=zones[0], TagSpecifications=_spec(name, "subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet must return a subnet- id, got {subnet_id!r}"

    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        MetadataOptions={"HttpTokens": "optional"}, TagSpecifications=_spec(name, "instance"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances must return an i- id, got {instance_id!r}"

    _wait(lambda: _state(ec2, instance_id), lambda s: s == "running", "the instance to run", 300.0)
    _wait(lambda: _matches(ec2, subnet_id), lambda m: m == {"optional": [instance_id], "required": []},
          "the filter to select the instance under optional only")

    changed = ec2.modify_instance_metadata_options(InstanceId=instance_id, HttpTokens="required")
    assert changed["InstanceId"] == instance_id, f"the change must name the instance, got {changed!r}"
    _wait(lambda: _matches(ec2, subnet_id), lambda m: m == {"optional": [], "required": [instance_id]},
          "the filter to select the instance under required only after the change")
    _wait(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["MetadataOptions"],
        lambda o: (o.get("HttpTokens"), o.get("State")) == ("required", "applied"),
        "the instance to report HttpTokens required with the change applied",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
