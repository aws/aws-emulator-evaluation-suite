"""run-instances-three-block-device-mappings-attach-one-volume-each."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-three-block-device-mappings-attach-one-volume-each"
GROUP = "block-device-mapping"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# device name -> (size GiB, volume type) asked for on top of the image's own root mapping
_EXTRA = {"/dev/sdf": (2, "gp3"), "/dev/sdg": (3, "gp2"), "/dev/sdh": (4, "standard")}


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


def _poll(read, done, what: str, ctx, cap_s: float = 600.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _instance(ec2, instance_id: str):
    """The instance, or None while a fresh id is not yet visible to DescribeInstances."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _terminate_and_wait(ec2, instance_id: str, ctx) -> None:
    """Terminate a launched instance; a NotFound for a fresh id is lag, not proof it is gone."""
    for attempt in range(10):
        try:
            ec2.terminate_instances(InstanceIds=[instance_id])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "terminated",
        f"instance {instance_id} terminated",
        ctx,
    )


def _volumes_of(ec2, instance_id: str) -> list:
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "attachment.instance-id", "Values": [instance_id]}]
    )
    return [v for page in pages for v in page["Volumes"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunInstances request carrying three extra BlockDeviceMapping entries attaches one new EBS
    volume per entry, at its device name with its size and type, and DeleteOnTermination removes them.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/block-device-mapping-concepts.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-bdm3-")
    zone = _zone_offering(ec2)
    image_id = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the image parameter must hold an ami- id, got {image_id!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.183.0.0/16", TagSpecifications=_tags(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.183.4.0/24", AvailabilityZone=zone, TagSpecifications=_tags(name, "subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    mappings = [
        {"DeviceName": dev, "Ebs": {"VolumeSize": size, "VolumeType": vtype, "DeleteOnTermination": True}}
        for dev, (size, vtype) in _EXTRA.items()
    ]
    reservation = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        BlockDeviceMappings=mappings,
        TagSpecifications=_tags(name, "instance") + _tags(name, "volume"),
    )
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, instance_id, ctx))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances must return an i- id, got {instance_id!r}"

    inst = _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "running" and set(_EXTRA) <= {m["DeviceName"] for m in i.get("BlockDeviceMappings", [])},
        f"instance {instance_id} running with every requested device mapped",
        ctx,
    )
    root = inst["RootDeviceName"]
    by_device = {m["DeviceName"]: m["Ebs"] for m in inst["BlockDeviceMappings"]}
    assert set(by_device) == set(_EXTRA) | {root}, (
        f"the instance should map the root {root!r} plus {sorted(_EXTRA)!r}, got {sorted(by_device)!r}"
    )
    volume_ids = {dev: ebs["VolumeId"] for dev, ebs in by_device.items()}
    assert len(set(volume_ids.values())) == len(volume_ids), f"each mapping needs its own volume, got {volume_ids!r}"
    for dev in _EXTRA:
        assert by_device[dev]["DeleteOnTermination"] is True, (
            f"{dev} should carry DeleteOnTermination True, got {by_device[dev]!r}"
        )

    volumes = _poll(
        lambda: {v["VolumeId"]: v for v in _volumes_of(ec2, instance_id)},
        lambda vs: set(vs) == set(volume_ids.values())
        and all(a["State"] == "attached" for v in vs.values() for a in v["Attachments"]),
        f"every mapped volume listed as attached to {instance_id}",
        ctx,
    )
    assert set(volumes) == set(volume_ids.values()), (
        f"DescribeVolumes by attachment should list exactly the mapped volumes {sorted(volume_ids.values())!r}, "
        f"got {sorted(volumes)!r}"
    )
    for dev, (size, vtype) in _EXTRA.items():
        vol = volumes[volume_ids[dev]]
        got = (vol["Size"], vol["VolumeType"], vol["AvailabilityZone"])
        assert got == (size, vtype, zone), f"volume at {dev} should be {(size, vtype, zone)!r}, got {got!r}"
        attach = [(a["InstanceId"], a["Device"]) for a in vol["Attachments"]]
        assert attach == [(instance_id, dev)], f"volume at {dev} should be attached there alone, got {attach!r}"

    _terminate_and_wait(ec2, instance_id, ctx)
    extra_ids = sorted(volume_ids[dev] for dev in _EXTRA)

    def _still_there() -> list:
        pages = ec2.get_paginator("describe_volumes").paginate(
            Filters=[{"Name": "volume-id", "Values": extra_ids}]
        )
        return [v["VolumeId"] for page in pages for v in page["Volumes"]]

    remaining = _poll(_still_there, lambda ids: ids == [], "every DeleteOnTermination volume deleted", ctx)
    assert remaining == [], f"volumes left after terminate: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
