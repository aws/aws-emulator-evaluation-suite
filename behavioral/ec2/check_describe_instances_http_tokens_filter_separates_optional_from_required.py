"""describe-instances-http-tokens-filter-separates-optional-from-required."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-http-tokens-filter-separates-optional-from-required"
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


def _tags(name: str, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}]


def _zone_for_type(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _terminate(ec2, instance_id: str) -> None:
    """Terminate one instance and wait until it is gone, so its subnet can be deleted."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    _until(lambda: _states(ec2, [instance_id]), lambda st: set(st) <= {"terminated"},
           "the instance to reach terminated", budget_s=400.0)


def _states(ec2, ids: list) -> list:
    """Each instance's state name; one not yet described reads as pending."""
    try:
        reservations = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return ["pending"]
    return [i["State"]["Name"] for r in reservations for i in r["Instances"]]


def _launch(ctx, ec2, name: str, subnet_id: str, image_id: str, http_tokens: str) -> str:
    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        MetadataOptions={"HttpTokens": http_tokens, "HttpEndpoint": "enabled"},
        TagSpecifications=_tags(name, "instance"),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances must return an i- id, got {instance_id!r}"
    return instance_id


def _selected(ec2, subnet_id: str, value: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "metadata-options.http-tokens", "Values": [value]},
            {"Name": "subnet-id", "Values": [subnet_id]},
            {"Name": "instance-state-name", "Values": ["pending", "running"]},
        ]
    )
    return sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])


def _until(read, ok, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The metadata-options.http-tokens filter selects by IMDSv2 setting: optional returns only the
    instance launched with HttpTokens optional, required only the one launched with required.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-imdsflt-")
    zone = _zone_for_type(ec2)
    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the public image parameter must hold an ami- id, got {image_id!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.163.0.0/16", TagSpecifications=_tags(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc must return a vpc- id, got {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.163.4.0/24", AvailabilityZone=zone, TagSpecifications=_tags(name, "subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet must return a subnet- id, got {subnet_id!r}"

    loose = _launch(ctx, ec2, name, subnet_id, image_id, "optional")
    strict = _launch(ctx, ec2, name, subnet_id, image_id, "required")

    _until(lambda: _states(ec2, [loose, strict]), lambda st: len(st) == 2 and set(st) <= {"pending", "running"},
           "both instances to be described")
    described = {
        i["InstanceId"]: i["MetadataOptions"]["HttpTokens"]
        for r in ec2.describe_instances(InstanceIds=[loose, strict])["Reservations"]
        for i in r["Instances"]
    }
    assert described == {loose: "optional", strict: "required"}, (
        f"each instance must report the HttpTokens it was launched with, got {described!r}"
    )

    _until(lambda: _selected(ec2, subnet_id, "optional"), lambda v: v == [loose],
           "metadata-options.http-tokens=optional to select the optional instance alone")
    _until(lambda: _selected(ec2, subnet_id, "required"), lambda v: v == [strict],
           "metadata-options.http-tokens=required to select the required instance alone")
    both = _selected(ec2, subnet_id, "optional") + _selected(ec2, subnet_id, "required")
    assert sorted(both) == sorted([loose, strict]), (
        f"the two filter values together must partition the subnet's two instances, got {both!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
