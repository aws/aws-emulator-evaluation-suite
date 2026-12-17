"""copy-image-keeps-each-snapshot-encryption-state-on-a-two-snapshot-ami."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-keeps-each-snapshot-encryption-state-on-a-two-snapshot-ami"
GROUP = "encryption"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"
_DATA = "/dev/xvdb"


def _shape(prefix: str, value):
    """Return ``value`` once it reads as an EC2 id of the ``<prefix>-<hex>`` form."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"expected a {prefix}- id, got {value!r}"
    )
    return value


def _guarded(step, *absent_codes: str):
    """A cleanup running ``step``; only the named not-found codes count as already done."""

    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return go


def _until(read, what: str, budget_s: float):
    """``read()`` every 2 s until truthy; raise naming ``what`` once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was not reached within {budget_s:.0f}s")
        time.sleep(2)


def _volume_available(ec2, volume_id: str) -> bool:
    state = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    assert state in ("creating", "available"), f"volume went to {state!r} while creating"
    return state == "available"


def _snapshot(ec2, snapshot_id: str):
    """The snapshot once it is completed; None while it is still pending."""
    snap = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
    assert snap["State"] in ("pending", "completed"), f"snapshot went to {snap['State']!r}"
    return snap if snap["State"] == "completed" else None


def _image(ec2, image_id: str):
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    return images[0] if images else None


def _remove_copy(ec2, image_id: str, budget_s: float) -> None:
    """Let a pending copy settle, deregister it, then delete every snapshot it owned."""
    deadline = time.monotonic() + budget_s
    image = _image(ec2, image_id)
    while image is not None and image["State"] == "pending" and time.monotonic() < deadline:
        time.sleep(2)
        image = _image(ec2, image_id)
    if image is None:
        return
    owned = [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    _guarded(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    for snapshot_id in owned:
        _guarded(lambda s=snapshot_id: ec2.delete_snapshot(SnapshotId=s),
                 "InvalidSnapshot.NotFound")()


def _ebs(image: dict) -> dict:
    """Device name to its EBS mapping, for every EBS-backed device of ``image``."""
    return {m["DeviceName"]: m["Ebs"] for m in image["BlockDeviceMappings"] if "Ebs" in m}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CopyImage with no encryption parameters, of an AMI backed by two snapshots, gives each
    copied snapshot its source's encryption state and key: the explicitly encrypted one stays under
    its key, the plain one keeps the state the account's encryption-by-default setting gave it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/how-ami-copy-works.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIEncryption.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-copy-mixed-")
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "copy-mixed-encryption"}]
    left = ctx.time_left()
    left = 1500.0 if left is None else left

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"])
    assert zones, f"{ctx.region} reported no available availability zone"

    by_default = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    assert isinstance(by_default, bool), f"EbsEncryptionByDefault was {by_default!r}"

    volumes = {}
    for device, extra in ((_ROOT, {}), (_DATA, {"Encrypted": True})):
        volume_id = _shape("vol", ec2.create_volume(
            AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
            TagSpecifications=[{"ResourceType": "volume", "Tags": labels}], **extra,
        )["VolumeId"])
        ctx.on_cleanup(_guarded(lambda v=volume_id: ec2.delete_volume(VolumeId=v),
                                "InvalidVolume.NotFound"))
        volumes[device] = volume_id
    for device, volume_id in volumes.items():
        _until(lambda v=volume_id: _volume_available(ec2, v), f"volume for {device} available", 300)

    sources = {}
    for device, volume_id in volumes.items():
        snapshot_id = _shape("snap", ec2.create_snapshot(
            VolumeId=volume_id, Description=f"{name} {device}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": labels}],
        )["SnapshotId"])
        ctx.on_cleanup(_guarded(lambda s=snapshot_id: ec2.delete_snapshot(SnapshotId=s),
                                "InvalidSnapshot.NotFound"))
        sources[device] = snapshot_id
    snaps = {device: _until(lambda s=sid: _snapshot(ec2, s), f"snapshot for {device} completed", 900)
             for device, sid in sources.items()}

    assert snaps[_DATA]["Encrypted"] is True and snaps[_DATA].get("KmsKeyId"), (
        f"the Encrypted=True volume's snapshot read Encrypted={snaps[_DATA]['Encrypted']!r}"
    )
    assert snaps[_ROOT]["Encrypted"] is by_default, (
        f"the plain volume's snapshot read Encrypted={snaps[_ROOT]['Encrypted']!r} "
        f"with EbsEncryptionByDefault={by_default!r}"
    )

    source_image = _shape("ami", ec2.register_image(
        Name=name, Architecture="x86_64", VirtualizationType="hvm", RootDeviceName=_ROOT,
        BlockDeviceMappings=[
            {"DeviceName": device, "Ebs": {"SnapshotId": sources[device], "VolumeType": "gp3",
                                           "DeleteOnTermination": True}}
            for device in (_ROOT, _DATA)
        ],
        TagSpecifications=[{"ResourceType": "image", "Tags": labels}],
    )["ImageId"])
    ctx.on_cleanup(_guarded(lambda: ec2.deregister_image(ImageId=source_image),
                            "InvalidAMIID.NotFound"))

    copy_name = f"{name}-copy"
    copy_id = _shape("ami", ec2.copy_image(
        Name=copy_name, SourceImageId=source_image, SourceRegion=ctx.region,
        TagSpecifications=[{"ResourceType": "image", "Tags": labels},
                           {"ResourceType": "snapshot", "Tags": labels}],
    )["ImageId"])
    ctx.on_cleanup(lambda: _remove_copy(ec2, copy_id, 900))

    def _copy_ready():
        image = _image(ec2, copy_id)
        if image is None:
            return None  # a fresh copy id can be unlisted for a moment
        assert image["State"] in ("pending", "available"), (
            f"the copied image went to {image['State']!r}"
        )
        return image if image["State"] == "available" else None

    copied = _until(_copy_ready, "the copied image available", max(60.0, left - 300.0))

    mapped = _ebs(copied)
    assert set(mapped) == {_ROOT, _DATA}, f"the copy maps EBS devices {sorted(mapped)!r}"
    copies = {device: _shape("snap", mapped[device]["SnapshotId"]) for device in mapped}
    assert all(copies[d] != sources[d] for d in copies), "the copy reuses a source snapshot"

    read = {s["SnapshotId"]: s for s in ec2.describe_snapshots(
        SnapshotIds=list(copies.values()))["Snapshots"]}
    assert set(read) == set(copies.values()), f"DescribeSnapshots returned {len(read)} of 2"
    for device in (_ROOT, _DATA):
        target, source = read[copies[device]], snaps[device]
        assert target["Encrypted"] is source["Encrypted"], (
            f"{device}: copy Encrypted={target['Encrypted']!r}, source {source['Encrypted']!r}"
        )
        assert target.get("KmsKeyId") == source.get("KmsKeyId"), (
            f"{device}: the copy's KmsKeyId (present={'KmsKeyId' in target!r}) is not the "
            f"source's (present={'KmsKeyId' in source!r})"
        )
        assert mapped[device]["Encrypted"] is source["Encrypted"], (
            f"{device}: the copy's mapping says Encrypted={mapped[device]['Encrypted']!r}"
        )
        assert target["VolumeSize"] == source["VolumeSize"] == 1, (
            f"{device}: copy is {target['VolumeSize']!r} GiB, source {source['VolumeSize']!r} GiB"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
