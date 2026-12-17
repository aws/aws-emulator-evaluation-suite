"""copy-image-token-reuse-with-a-changed-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-image-token-reuse-with-a-changed-name-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _assert_id(value: str, prefix: str, what: str) -> None:
    """Raise unless ``value`` is an EC2 id of the form ``<prefix>-`` and 8 to 17 hex digits."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value), (
        f"{what} returned {value!r}, not a {prefix}- id"
    )


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _poll(ctx, read, done, what: str, wanted: float):
    """Re-read until ``done(value)``; raises naming the last value when the deadline passes."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _image_state(ec2, image_id: str) -> str | None:
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    return images[0]["State"] if images else None


def _drop_image(ctx, ec2, image_id: str) -> None:
    """Deregister an image once it is no longer pending, with the snapshots it owns."""
    _poll(ctx, lambda: _image_state(ec2, image_id), lambda s: s != "pending",
          f"image {image_id} leaving pending", 900.0)
    ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)


def _images_named(ec2, names: list[str]) -> list[dict]:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": "name", "Values": names}]
    )
    return [image for page in pages for image in page["Images"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyImage replayed with its client token and identical parameters returns the first copy's
    image id without a second copy; the same token with a changed Name is refused and creates none.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-behav-ec2-cpimg-")
    copy_name = f"{base}-copy"
    changed_name = f"{base}-renamed"
    token = ctx.unique_name("sim2real-ct-")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"

    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
        TagSpecifications=_tagged("volume", base),
    )["VolumeId"]
    _assert_id(volume_id, "vol", "CreateVolume")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id),
                             "InvalidVolume.NotFound"))
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, TagSpecifications=_tagged("snapshot", base)
    )["SnapshotId"]
    _assert_id(snapshot_id, "snap", "CreateSnapshot")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id),
                             "InvalidSnapshot.NotFound"))
    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snapshot_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    source_id = ec2.register_image(
        Name=f"{base}-source",
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snapshot_id, "VolumeType": "gp3",
                                      "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", base),
    )["ImageId"]
    _assert_id(source_id, "ami", "RegisterImage")
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source_id),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    _poll(ctx, lambda: _image_state(ec2, source_id), lambda s: s == "available",
          f"source image {source_id} available", 600.0)

    def copy(name: str) -> dict:
        return ec2.copy_image(
            SourceImageId=source_id, SourceRegion=ctx.region, Name=name, ClientToken=token,
            TagSpecifications=_tagged("image", base) + _tagged("snapshot", base),
        )

    first_id = copy(copy_name)["ImageId"]
    ctx.on_cleanup(_teardown(lambda: _drop_image(ctx, ec2, first_id),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    _assert_id(first_id, "ami", "CopyImage")
    assert first_id != source_id, (
        f"CopyImage returned {first_id!r}, expected a new image id"
    )

    replay_id = copy(copy_name)["ImageId"]
    if replay_id != first_id:
        ctx.on_cleanup(_teardown(lambda: _drop_image(ctx, ec2, replay_id),
                                 "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    assert replay_id == first_id, (
        f"the identical replay returned {replay_id!r}, not the first copy's {first_id!r}"
    )

    got = _refusal(lambda: copy(changed_name))
    assert got == (
        "IdempotentParameterMismatch",
        "Arguments on this idempotent request are inconsistent with arguments used in"
        " previous request(s).",
    ), f"CopyImage with a reused token and a changed Name answered {got!r}"

    copies = _poll(ctx, lambda: _images_named(ec2, [copy_name, changed_name]),
                   lambda found: any(i["ImageId"] == first_id for i in found),
                   f"copy {first_id} listed under its name", 300.0)
    listed = sorted((i["ImageId"], i["Name"]) for i in copies)
    assert listed == [(first_id, copy_name)], (
        f"images named after the copy were {listed!r}; expected only the first copy"
    )

    again_id = copy(copy_name)["ImageId"]
    assert again_id == first_id, (
        f"the identical call after the refusal returned {again_id!r}, not {first_id!r}"
    )

    _poll(ctx, lambda: _image_state(ec2, first_id), lambda s: s == "available",
          f"copy {first_id} available", 1200.0)

    settled = sorted(
        (i["ImageId"], i["Name"]) for i in _images_named(ec2, [copy_name, changed_name])
    )
    assert settled == [(first_id, copy_name)], (
        f"images named after the copy settled were {settled!r}; expected only the first copy"
    )
    snapshots = ec2.describe_snapshots(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [base]}]
    )["Snapshots"]
    assert len(snapshots) == 2, (
        f"snapshots tagged for this check were {sorted(x['SnapshotId'] for x in snapshots)!r};"
        " expected the source snapshot and the single copy's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
