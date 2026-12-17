"""create-image-tag-specifications-split-between-the-ami-and-its-snapshots."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-image-tag-specifications-split-between-the-ami-and-its-snapshots"
GROUP = "ami-tagging"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 1 s to 2 s; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the request succeeded with {got!r}")


def _gone(fn, *codes: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _kv(tag_list) -> dict:
    return {t["Key"]: t["Value"] for t in tag_list or []}


def _base_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 EBS image in the region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _owned_snapshots(ec2, label: str) -> list:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
    )
    return [s["SnapshotId"] for page in pages for s in page["Snapshots"]]


def _delete_snapshots(ec2, label: str) -> None:
    for sid in _owned_snapshots(ec2, label):
        _gone(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateImage applies its image tag specification to the AMI alone and its snapshot tag
    specification to every snapshot it takes, and refuses a resource type other than those two.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ami-tagsplit-")
    mark = [{"Key": "sim2real", "Value": label}]

    def spec(kind: str, extra: dict | None = None) -> dict:
        return {"ResourceType": kind,
                "Tags": mark + [{"Key": k, "Value": v} for k, v in (extra or {}).items()]}

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=[spec("vpc")])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[spec("subnet")],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    instance_id = ec2.run_instances(
        ImageId=_base_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[spec("instance"), spec("volume")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    image_name = f"{label}-img"
    code, message = _refusal(lambda: ec2.create_image(
        InstanceId=instance_id, Name=f"{image_name}-refused", NoReboot=True,
        TagSpecifications=[spec("image"), spec("volume")],
    ))
    assert (code, message) == (
        "InvalidParameterValue",
        "'volume' is not a valid taggable resource type for this operation.",
    ), f"CreateImage with a volume tag specification gave {(code, message)!r}"
    refused = ec2.describe_images(Owners=["self"], Filters=[{"Name": "name", "Values": [f"{image_name}-refused"]}])
    assert refused["Images"] == [], f"the refused request registered {len(refused['Images'])} image(s)"

    # Snapshots are found by tag for teardown, so this runs after the image is deregistered.
    ctx.on_cleanup(lambda: _delete_snapshots(ec2, label))
    image_id = ec2.create_image(
        InstanceId=instance_id, Name=image_name, NoReboot=True,
        TagSpecifications=[spec("image", {"part": "ami"}), spec("snapshot", {"part": "snapshot"})],
    )["ImageId"]
    ctx.on_cleanup(_gone(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"image id {image_id!r}"

    def read_image():
        found = ec2.describe_images(ImageIds=[image_id])["Images"]
        return found[0] if found else {}

    image = _poll(read_image, lambda i: i.get("State") in ("available", "failed"),
                  "the new image reaching a terminal state", 1200.0)
    assert image["State"] == "available", f"the image ended {image['State']!r}"
    ami_want = {"sim2real": label, "part": "ami"}
    ami_tags = _poll(lambda: _kv(read_image().get("Tags")), lambda t: t == ami_want,
                     "the AMI listing exactly its image tags", 60.0)
    assert ami_tags == ami_want, f"the AMI carries tags {ami_tags!r}"

    snapshot_ids = sorted(m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"] if "Ebs" in m)
    assert snapshot_ids, f"the image maps no EBS snapshot: {image['BlockDeviceMappings']!r}"
    for sid in snapshot_ids:
        assert re.fullmatch(r"snap-[0-9a-f]{8,17}", sid), f"snapshot id {sid!r}"
    snap_want = {sid: {"sim2real": label, "part": "snapshot"} for sid in snapshot_ids}

    def read_snapshot_tags() -> dict:
        found = ec2.describe_snapshots(SnapshotIds=snapshot_ids)["Snapshots"]
        return {s["SnapshotId"]: _kv(s.get("Tags")) for s in found}

    snap_tags = _poll(read_snapshot_tags, lambda t: t == snap_want,
                      "every snapshot of the image listing exactly its snapshot tags", 60.0)
    assert snap_tags == snap_want, f"the image's snapshots carry tags {snap_tags!r}"

    def read_listed() -> set:
        listed = set()
        pages = ec2.get_paginator("describe_tags").paginate(
            Filters=[{"Name": "resource-id", "Values": [image_id, *snapshot_ids]},
                     {"Name": "key", "Values": ["part"]}]
        )
        for page in pages:
            listed |= {(t["ResourceId"], t["ResourceType"], t["Value"]) for t in page["Tags"]}
        return listed

    want = {(image_id, "image", "ami")} | {(s, "snapshot", "snapshot") for s in snapshot_ids}
    listed = _poll(read_listed, lambda got: got == want, "DescribeTags listing the part tag", 60.0)
    assert listed == want, f"DescribeTags lists the part tag as {sorted(listed)!r}"

    instance_tags = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert "part" not in _kv(instance_tags.get("Tags")), "the source instance picked up an image tag"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
