"""copy-image-carries-user-tags-only-when-requested."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-carries-user-tags-only-when-requested"
GROUP = "ami"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"
_SOURCE_TAGS = {"ledger-team": "payments", "build-stage": "blue"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 120.0))


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s to 20 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    return zones[0]


def _image(ec2, image_id: str) -> dict:
    try:
        found = ec2.describe_images(ImageIds=[image_id])["Images"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise
        return {}
    return found[0] if found else {}


def _copies(ec2, image_ids: list[str]) -> dict:
    """The copies by id; a copy that failed stops the wait at once."""
    found = {i["ImageId"]: i for i in ec2.describe_images(ImageIds=image_ids)["Images"]}
    failed = {k: v.get("StateReason", {}).get("Code") for k, v in found.items() if v["State"] == "failed"}
    assert not failed, f"a copy failed: {failed!r}"
    return found


def _tag_map(image: dict) -> dict:
    return {t["Key"]: t["Value"] for t in image.get("Tags", [])}


def _snapshots_of(image: dict) -> list[str]:
    return [
        m["Ebs"]["SnapshotId"]
        for m in image.get("BlockDeviceMappings", [])
        if m.get("Ebs", {}).get("SnapshotId")
    ]


def _drop_image(ec2, image_id: str) -> None:
    """Deregister an AMI and delete the snapshots it was built on."""
    image = _image(ec2, image_id)
    try:
        ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise
    for snap in _snapshots_of(image):
        _teardown(
            lambda s=snap: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound"
        )()


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    """Delete the source snapshot once no AMI registered on it remains."""
    delay = 1.0
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            # An AMI deregistered moments ago can still hold the snapshot briefly.
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _labels(name: str, extra: dict | None = None) -> list[dict]:
    tags_ = {"Name": name, "sim2real": CHECK, **(extra or {})}
    return [{"Key": k, "Value": v} for k, v in tags_.items()]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CopyImage with CopyImageTags gives the new AMI the source AMI's user tags; a copy without
    it carries only the tags its own request names, and the source keeps its tags either way.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-amitags-")

    volume_id = ec2.create_volume(
        AvailabilityZone=_zone(ec2),
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": _labels(name)}],
    )["VolumeId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")
    )
    _poll(
        lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
        lambda s: s == "available",
        "volume available",
        _budget(ctx, 300.0),
    )

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id,
        Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _labels(name)}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, snapshot_id))
    _poll(
        lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        "snapshot completed",
        _budget(ctx, 900.0),
    )

    source_id = ec2.register_image(
        Name=f"{name}-src",
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName=_ROOT,
        BlockDeviceMappings=[{
            "DeviceName": _ROOT,
            "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True, "VolumeType": "gp3"},
        }],
        TagSpecifications=[{"ResourceType": "image", "Tags": _labels(name, _SOURCE_TAGS)}],
    )["ImageId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.deregister_image(ImageId=source_id), "InvalidAMIID.NotFound")
    )

    carried_id = ec2.copy_image(
        SourceImageId=source_id,
        SourceRegion=ctx.region,
        Name=f"{name}-carried",
        CopyImageTags=True,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": _labels(name)}],
    )["ImageId"]
    ctx.on_cleanup(lambda: _drop_image(ec2, carried_id))

    plain_id = ec2.copy_image(
        SourceImageId=source_id,
        SourceRegion=ctx.region,
        Name=f"{name}-plain",
        TagSpecifications=[
            {"ResourceType": "image", "Tags": _labels(name, {"copy-kind": "plain"})},
            {"ResourceType": "snapshot", "Tags": _labels(name)},
        ],
    )["ImageId"]
    ctx.on_cleanup(lambda: _drop_image(ec2, plain_id))
    assert len({source_id, carried_id, plain_id}) == 3, (
        f"the copies did not get distinct ids: source={source_id!r} carried={carried_id!r} "
        f"plain={plain_id!r}"
    )

    images = _poll(
        lambda: _copies(ec2, [carried_id, plain_id]),
        lambda m: len(m) == 2 and all(i["State"] == "available" for i in m.values()),
        "both copies available",
        _budget(ctx, 1500.0),
    )
    states = {i: images[i]["State"] for i in images}
    assert states == {carried_id: "available", plain_id: "available"}, (
        f"copies ended in states {sorted(states.values())!r}, expected both available"
    )

    expected_carried = {"Name": name, "sim2real": CHECK, **_SOURCE_TAGS}
    carried_tags = _poll(
        lambda: _tag_map(_image(ec2, carried_id)),
        lambda t: t == expected_carried,
        "copied tags on the CopyImageTags copy",
        _budget(ctx, 60.0),
    )
    assert carried_tags == expected_carried, (
        f"the CopyImageTags copy has tags {carried_tags!r}, expected {expected_carried!r}"
    )

    expected_plain = {"Name": name, "sim2real": CHECK, "copy-kind": "plain"}
    plain_tags = _poll(
        lambda: _tag_map(_image(ec2, plain_id)),
        lambda t: t == expected_plain,
        "request tags on the default copy",
        _budget(ctx, 60.0),
    )
    leaked = sorted(set(_SOURCE_TAGS) & set(plain_tags))
    assert leaked == [], f"the default copy carries source tags {leaked!r}: {plain_tags!r}"

    source = _image(ec2, source_id)
    assert _tag_map(source) == expected_carried, (
        f"the source AMI's tags changed to {_tag_map(source)!r}"
    )
    copied_snaps = set(_snapshots_of(images[carried_id])) | set(_snapshots_of(images[plain_id]))
    assert len(copied_snaps) == 2 and snapshot_id not in copied_snaps, (
        f"each copy should own one new snapshot, distinct from the source's; "
        f"got {len(copied_snaps)} distinct, source reused={snapshot_id in copied_snaps}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
