"""create-image-virtual-name-mapping-adds-instance-store-entry-without-a-snapshot."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-image-virtual-name-mapping-adds-instance-store-entry-without-a-snapshot"
GROUP = "images"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"
_STORE_DEVICE = "/dev/sdc"
_STORE_NAME = "ephemeral0"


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return time.monotonic() + max(30.0, min(cap_s, left - 120.0))


def _base_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 EBS image in the Region."""
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert found, "the Region lists no Amazon-owned Amazon Linux 2023 x86_64 image"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet(ctx, ec2) -> str:
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
    }
    zones = sorted(z for z in net.subnets if z in offered and z in up)
    assert zones, f"no subnet of the network sits in a zone offering {_INSTANCE_TYPE}: {sorted(net.subnets)!r}"
    return net.subnets[zones[0]]


def _image_state(ec2, image_id: str) -> dict:
    try:
        images = ec2.describe_images(ImageIds=[image_id])["Images"]
    except ClientError as exc:
        # A new image id can read as unknown for a moment after CreateImage returns it.
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise
        return {}
    return images[0] if images else {}


def _deregister(ec2, image_id: str) -> None:
    ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)


def _tagged_snapshots(ec2, label: str) -> list[dict]:
    out: list[dict] = []
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
    )
    for page in pages:
        out.extend(page["Snapshots"])
    return out


def _delete_snapshots(ec2, label: str) -> None:
    for snap in _tagged_snapshots(ec2, label):
        try:
            ec2.delete_snapshot(SnapshotId=snap["SnapshotId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CreateImage block device mapping of DeviceName and VirtualName records an instance store
    entry on the new AMI, beside the root EBS mapping, and no snapshot is taken for it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/adding-instance-storage-ami.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-img-store-")

    reservation = ec2.run_instances(
        ImageId=_base_image(ec2),
        InstanceType=_INSTANCE_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=_subnet(ctx, ec2),
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": label}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": label}]},
        ],
    )
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda iid=instance_id: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned an instance id of shape {instance_id!r}"
    root_device = reservation["Instances"][0]["RootDeviceName"]

    end = _deadline(ctx, 600.0)
    state = None
    while time.monotonic() < end:
        try:
            state = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["State"]["Name"]
        except ClientError as exc:
            # A new instance id can read as unknown for a moment after RunInstances returns it.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            state = None
        if state not in (None, "pending"):
            break
        time.sleep(2)
    assert state == "running", f"the source instance settled in {state!r}, expected 'running'"

    # Snapshots are swept by tag whether or not the image registers, so this runs after the deregister.
    ctx.on_cleanup(lambda: _delete_snapshots(ec2, label))
    image_id = ec2.create_image(
        InstanceId=instance_id,
        Name=label,
        Description="instance store mapping added at image creation",
        NoReboot=True,
        BlockDeviceMappings=[{"DeviceName": _STORE_DEVICE, "VirtualName": _STORE_NAME}],
        TagSpecifications=[
            {"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": label}]},
            {"ResourceType": "snapshot", "Tags": [{"Key": "sim2real", "Value": label}]},
        ],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda img=image_id: _deregister(ec2, img), "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"CreateImage returned an image id of shape {image_id!r}"

    end = _deadline(ctx, 1200.0)
    image: dict = {}
    pause = 2.0
    while time.monotonic() < end:
        image = _image_state(ec2, image_id)
        if image.get("State") in ("available", "failed", "error"):
            break
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)
    assert image.get("State") == "available", (
        f"the new image settled in {image.get('State')!r} ({image.get('StateReason')!r}), expected 'available'"
    )

    by_device = {m["DeviceName"]: m for m in image["BlockDeviceMappings"]}
    store = by_device.get(_STORE_DEVICE)
    assert store == {"DeviceName": _STORE_DEVICE, "VirtualName": _STORE_NAME}, (
        f"the image's {_STORE_DEVICE} mapping was {store!r}, expected an {_STORE_NAME} instance store entry"
    )
    root = by_device.get(root_device, {})
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", root.get("Ebs", {}).get("SnapshotId", "")), (
        f"the image's root mapping {root_device} carries no EBS snapshot: {root!r}"
    )
    assert set(by_device) == {root_device, _STORE_DEVICE}, (
        f"the image maps devices {sorted(by_device)!r}, expected the root {root_device!r} and {_STORE_DEVICE!r}"
    )

    snaps = _tagged_snapshots(ec2, label)
    assert [s["SnapshotId"] for s in snaps] == [root["Ebs"]["SnapshotId"]], (
        f"the image produced {len(snaps)} tagged snapshot(s); expected exactly the root volume's"
    )
    assert snaps[0]["VolumeSize"] == root["Ebs"]["VolumeSize"], (
        f"the root snapshot is {snaps[0]['VolumeSize']} GiB but the mapping says {root['Ebs']['VolumeSize']} GiB"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
