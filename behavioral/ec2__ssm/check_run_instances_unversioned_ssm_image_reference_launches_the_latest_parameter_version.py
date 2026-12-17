"""run-instances-unversioned-ssm-image-reference-launches-the-latest-parameter-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-unversioned-ssm-image-reference-launches-the-latest-parameter-version"
GROUP = "ssm-alias-resolution"
SERVICES = ["ec2", "ssm"]

_OLDER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64"
_NEWER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.12-x86_64"
_TYPE = "t3.micro"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(*kinds: str) -> list[dict]:
    return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]


def _latest(ssm, name: str, version: int) -> str:
    """The value of ``name`` once Parameter Store serves ``version`` as its latest."""
    deadline = time.monotonic() + 180
    param = None
    while True:
        try:
            param = ssm.get_parameter(Name=name)["Parameter"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        if param is not None and param["Version"] == version:
            return param["Value"]
        if time.monotonic() > deadline:
            raise AssertionError(f"version {version} was not served within 180 s: {param!r}")
        time.sleep(1)


def _terminate_all(ec2, ids: list[str]) -> None:
    """Terminate every launched instance at once, then wait until each reads terminated."""
    if not ids:
        return
    ec2.terminate_instances(InstanceIds=list(ids))
    deadline = time.monotonic() + 600
    while True:
        pages = ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids))
        states = {i["InstanceId"]: i["State"]["Name"]
                  for p in pages for r in p["Reservations"] for i in r["Instances"]}
        if states and all(v == "terminated" for v in states.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated after 600 s: {states!r}")
        time.sleep(2)


def _images(ec2, ids: list[str]) -> dict:
    """Instance id to ImageId, polled until a new launch is visible to DescribeInstances."""
    deadline = time.monotonic() + 120
    while True:
        try:
            pages = ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids))
            return {i["InstanceId"]: i["ImageId"]
                    for p in pages for r in p["Reservations"] for i in r["Instances"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the launched instances never became describable") from exc
        time.sleep(2)


def _subnet_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}: offerings {sorted(offered)!r}"
    return zones[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances with ImageId resolve:ssm:<name> and no version launches the image of the
    parameter's latest version, while resolve:ssm:<name>:1 launches version 1's image.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-systems-manager-parameter-to-find-AMI.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    older = ssm.get_parameter(Name=_OLDER)["Parameter"]["Value"]
    newer = ssm.get_parameter(Name=_NEWER)["Parameter"]["Value"]
    assert older != newer, f"the two public parameters name one image {older!r}"

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24",
                               AvailabilityZone=_subnet_zone(ec2),
                               TagSpecifications=_tag_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    name = "/" + ctx.unique_name("sim2real-xsvc-launch-ami-")
    ssm.put_parameter(Name=name, Value=older, Type="String", DataType="aws:ec2:image",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    first = _latest(ssm, name, 1)
    assert first == older, f"version 1 serves {first!r}, expected {older!r}"
    ssm.put_parameter(Name=name, Value=newer, Type="String", DataType="aws:ec2:image",
                      Overwrite=True)
    served = _latest(ssm, name, 2)
    assert served == newer, f"version 2 serves {served!r}, expected {newer!r}"

    launched: list[str] = []
    ctx.on_cleanup(lambda: _terminate_all(ec2, launched))
    for reference in (f"resolve:ssm:{name}", f"resolve:ssm:{name}:1"):
        reservation = ec2.run_instances(
            ImageId=reference, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
            TagSpecifications=_tag_spec("instance", "volume"),
        )
        iid = reservation["Instances"][0]["InstanceId"]
        launched.append(iid)
        assert _INSTANCE_ID.fullmatch(iid), f"instance id is {iid!r}"

    found = _images(ec2, launched)
    got = (found.get(launched[0]), found.get(launched[1]))
    assert got == (newer, older), (
        f"the unversioned and :1 launches run images {got!r}, expected {(newer, older)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
