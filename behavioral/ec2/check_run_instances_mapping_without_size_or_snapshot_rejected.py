"""run-instances-mapping-without-size-or-snapshot-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-mapping-without-size-or-snapshot-rejected"
GROUP = "block-device-mapping"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZED = "/dev/sdf"
_UNSIZED = "/dev/sdg"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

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


def _zone_offering(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _terminate_ids(ec2, ids: list, ctx) -> None:
    """Terminate what a wrongly accepted launch returned, and wait until it is terminated."""
    if not ids:
        return
    for attempt in range(10):  # a NotFound for a fresh id is lag, not proof it is gone
        try:
            ec2.terminate_instances(InstanceIds=list(ids))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(5.0, min(600.0, left - 60.0)))
    while True:
        states = [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=list(ids))["Reservations"]
            for i in r["Instances"]
        ]
        if states and all(s == "terminated" for s in states):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(ids)} wrongly launched instance(s) not terminated; states {states!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a BlockDeviceMapping list whose second EBS entry names neither a
    VolumeSize nor a SnapshotId, while the list with both entries sized passes a DryRun.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/block-device-mapping-concepts.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-bdmsz-")
    zone = _zone_offering(ec2)
    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the image parameter must hold an ami- id, got {image_id!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.187.0.0/16", TagSpecifications=_tags(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.187.4.0/24", AvailabilityZone=zone, TagSpecifications=_tags(name, "subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    wrongly_launched: list = []
    ctx.on_cleanup(lambda: _terminate_ids(ec2, wrongly_launched, ctx))

    def request(second_ebs: dict, *, dry_run: bool) -> tuple:
        """``(code, message)`` of the refusal; a launch is kept for teardown and fails the check."""
        try:
            res = ec2.run_instances(
                ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
                BlockDeviceMappings=[
                    {"DeviceName": _SIZED, "Ebs": {"VolumeSize": 2, "VolumeType": "gp3", "DeleteOnTermination": True}},
                    {"DeviceName": _UNSIZED, "Ebs": second_ebs},
                ],
                DryRun=dry_run, TagSpecifications=_tags(name, "instance") + _tags(name, "volume"),
            )
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        wrongly_launched.extend(i["InstanceId"] for i in res["Instances"])
        raise AssertionError(f"expected the request to be refused, but it launched {len(res['Instances'])} instance(s)")

    sized = {"VolumeSize": 3, "VolumeType": "gp3", "DeleteOnTermination": True}
    control = request(sized, dry_run=True)
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"the DryRun of two sized entries should pass validation, got {control!r}"
    )

    got = request({"VolumeType": "gp3", "DeleteOnTermination": True}, dry_run=False)
    assert got == ("MissingParameter", "The request must contain the parameter size or snapshotId"), (
        f"an EBS entry at {_UNSIZED} with neither size nor snapshot gave {got!r}"
    )

    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:Name", "Values": [name]}, {"Name": "subnet-id", "Values": [subnet_id]}]
    )
    found = [i["InstanceId"] for page in pages for r in page["Reservations"] for i in r["Instances"]]
    assert found == [], f"the refused request must launch nothing in the subnet, found {len(found)} instance(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
