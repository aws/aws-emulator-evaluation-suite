"""image-watermark-key-filter-follows-copies-after-source-detach."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-watermark-key-filter-follows-copies-after-source-detach"
GROUP = "ami-watermarks"
SERVICES = ["ec2"]

_KEY_FILTER = "image-watermark.watermark-key"
_ORIGIN_FILTER = "image-watermark.source-image-id"


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _image_state(ec2, image_id: str) -> str | None:
    images = ec2.describe_images(ImageIds=[image_id])["Images"]
    return images[0]["State"] if images else None


def _own_images_matching(ec2, name: str, value: str) -> set[str]:
    found: set[str] = set()
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": name, "Values": [value]}]
    )
    for page in pages:
        found.update(img["ImageId"] for img in page["Images"])
    return found


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _watermark_keys(ec2, image_id: str) -> list[dict]:
    return ec2.describe_images(ImageIds=[image_id])["Images"][0].get("ImageWatermarks", [])


def _deregister(ec2, image_id: str) -> None:
    ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The image-watermark.watermark-key filter returns every owned AMI carrying the key, a copy
    included; once the key is detached from the source AMI it returns the copy alone.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-watermark.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available Availability Zone in {ctx.region!r}"

    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
        TagSpecifications=_tagged("volume", ctx.unique_name("sim2real-wmk-vol")),
    )["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=volume_id: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    assert volume_id.startswith("vol-"), f"volume id has an unexpected form: {volume_id!r}"
    _wait_for(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
              lambda s: s == "available", "volume available", 120.0)

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id, Description="sim2real watermark source",
        TagSpecifications=_tagged("snapshot", ctx.unique_name("sim2real-wmk-snap")),
    )["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snapshot_id: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound"))
    assert snapshot_id.startswith("snap-"), f"snapshot id has an unexpected form: {snapshot_id!r}"
    _wait_for(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
              lambda s: s == "completed", "snapshot completed", 300.0)

    source_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-wmk-src"),
        Architecture="x86_64", VirtualizationType="hvm", EnaSupport=True, RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True}}],
        TagSpecifications=_tagged("image", ctx.unique_name("sim2real-wmk-src")),
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=source_id: _deregister(ec2, i), "InvalidAMIID.NotFound"))
    assert source_id.startswith("ami-"), f"image id has an unexpected form: {source_id!r}"
    _wait_for(lambda: _image_state(ec2, source_id), lambda s: s == "available", "source AMI available", 300.0)

    watermark_name = ctx.unique_name("sim2real-wmk")
    key = ec2.attach_image_watermark(ImageId=source_id, WatermarkName=watermark_name)["WatermarkKey"]
    assert key == f"{ctx.account}:{watermark_name}", f"expected key '<account>:{watermark_name}', got {key!r}"

    copy_id = ec2.copy_image(
        Name=ctx.unique_name("sim2real-wmk-copy"), SourceImageId=source_id, SourceRegion=ctx.region,
        TagSpecifications=_tagged("image", ctx.unique_name("sim2real-wmk-copy"))
        + _tagged("snapshot", ctx.unique_name("sim2real-wmk-copysnap")),
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=copy_id: _deregister(ec2, i), "InvalidAMIID.NotFound"))
    assert copy_id.startswith("ami-") and copy_id != source_id, f"copy id unexpected: {copy_id!r}"
    _wait_for(lambda: _image_state(ec2, copy_id), lambda s: s == "available", "copied AMI available",
              max(60.0, min(1200.0, left - 300.0)))

    inherited = _watermark_keys(ec2, copy_id)
    assert [w["WatermarkKey"] for w in inherited] == [key], f"copy should carry exactly the source key, got {inherited!r}"
    assert inherited[0].get("SourceImageId") == source_id, (
        f"copy's watermark should name the source AMI as its origin, got {inherited[0].get('SourceImageId')!r}"
    )
    assert inherited[0].get("SourceImageRegion") == ctx.region, (
        f"copy's watermark origin Region should be {ctx.region!r}, got {inherited[0].get('SourceImageRegion')!r}"
    )

    both = _wait_for(lambda: _own_images_matching(ec2, _KEY_FILTER, key), lambda s: s == {source_id, copy_id},
                     "filter returning source and copy", 120.0)
    assert both == {source_id, copy_id}, f"filter should return the source and its copy, got {sorted(both)!r}"

    by_origin = _wait_for(lambda: _own_images_matching(ec2, _ORIGIN_FILTER, source_id),
                          lambda s: s == {source_id, copy_id}, "origin filter returning source and copy", 120.0)
    assert by_origin == {source_id, copy_id}, f"origin filter should return source and copy, got {sorted(by_origin)!r}"

    detached = ec2.detach_image_watermark(ImageId=source_id, WatermarkKey=key)
    assert detached["Return"] is True, f"detaching an attached key should return true, got {detached!r}"
    _wait_for(lambda: _watermark_keys(ec2, source_id), lambda w: w == [], "source AMI without watermarks", 120.0)

    only_copy = _wait_for(lambda: _own_images_matching(ec2, _KEY_FILTER, key), lambda s: s == {copy_id},
                          "filter returning the copy alone", 120.0)
    assert only_copy == {copy_id}, f"after the source detach the filter should return only the copy, got {sorted(only_copy)!r}"
    origin_after = _wait_for(lambda: _own_images_matching(ec2, _ORIGIN_FILTER, source_id),
                             lambda s: s == {copy_id}, "origin filter returning the copy alone", 120.0)
    assert origin_after == {copy_id}, f"origin filter after the detach should return only the copy, got {sorted(origin_after)!r}"
    kept = [w["WatermarkKey"] for w in _watermark_keys(ec2, copy_id)]
    assert kept == [key], f"detaching from the source should leave the copy's watermark, got {kept!r}"

    unknown_key = f"{ctx.account}:{ctx.unique_name('sim2real-wmk-none')}"
    none = _own_images_matching(ec2, _KEY_FILTER, unknown_key)
    assert none == set(), f"a key attached to no AMI should match nothing, got {sorted(none)!r}"

    # The undotted name is not a filter DescribeImages accepts; the dotted one above is.
    code, message = _refusal(lambda: ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "image-watermark-key", "Values": [key]}]))
    assert (code, message) == ("InvalidParameterValue", "The filter 'image-watermark-key' is invalid"), (
        f"expected the undotted filter name refused, got {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
