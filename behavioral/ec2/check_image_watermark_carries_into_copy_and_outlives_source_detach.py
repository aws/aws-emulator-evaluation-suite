"""image-watermark-carries-into-copy-and-outlives-source-detach."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-watermark-carries-into-copy-and-outlives-source-detach"
GROUP = "ami-watermarks"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 150.0))


def _poll(read, settled, what: str, budget_s: float):
    """Read until ``settled(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _image(ec2, image_id: str) -> dict:
    return ec2.describe_images(ImageIds=[image_id])["Images"][0]


def _marks(ec2, image_id: str) -> dict:
    """The image's watermarks by key."""
    return {w["WatermarkKey"]: w for w in _image(ec2, image_id).get("ImageWatermarks", [])}


def _carrying(ec2, key: str) -> set:
    pages = ec2.get_paginator("describe_images").paginate(
        Owners=["self"], Filters=[{"Name": "image-watermark.watermark-key", "Values": [key]}])
    return {img["ImageId"] for page in pages for img in page["Images"]}


def _drop_image(ec2, image_id: str) -> None:
    """Deregister the image and the snapshots behind it."""
    ec2.deregister_image(ImageId=image_id, DeleteAssociatedSnapshots=True)


def _source_image(ctx, ec2, tag_list: list) -> str:
    """A private HVM image over a snapshot of a fresh 1 GiB volume."""
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    volume = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3",
                               TagSpecifications=[{"ResourceType": "volume", "Tags": tag_list}])["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=volume: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume), f"CreateVolume returned {volume!r}"
    _poll(lambda: ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]["State"],
          lambda s: s == "available", "volume available", _budget(ctx, 120.0))
    snapshot = ec2.create_snapshot(VolumeId=volume, Description="sim2real watermark source",
                                   TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag_list}])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snapshot: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot), f"CreateSnapshot returned {snapshot!r}"
    _poll(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot])["Snapshots"][0]["State"],
          lambda s: s == "completed", "snapshot completed", _budget(ctx, 400.0))
    image_id = ec2.register_image(
        Name=ctx.unique_name("sim2real-wm-src-"), Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag_list}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image_id: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned {image_id!r}"
    _poll(lambda: _image(ec2, image_id)["State"], lambda s: s == "available", "source image available",
          _budget(ctx, 300.0))
    return image_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A watermark attached to an image is listed in DescribeImages on that image and on its copy,
    still naming the source image, and detaching it from the source leaves the copy's in place.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-watermark.html
    """
    ec2 = ctx.client("ec2")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    source = _source_image(ctx, ec2, tag_list)
    unmarked = _marks(ec2, source)
    assert unmarked == {}, f"a new image already lists watermarks {sorted(unmarked)!r}"

    name = ctx.unique_name("sim2real-provenance-")
    key = ec2.attach_image_watermark(ImageId=source, WatermarkName=name)["WatermarkKey"]
    assert key == f"{ctx.account}:{name}", f"AttachImageWatermark returned key {key!r}"
    on_source = _poll(lambda: _marks(ec2, source), lambda m: key in m, "the watermark on the source",
                      _budget(ctx, 120.0))
    assert set(on_source) == {key}, f"the source lists watermarks {sorted(on_source)!r}"
    mark = on_source[key]
    assert (mark["SourceImageId"], mark["SourceImageRegion"]) == (source, ctx.region), (
        f"the source's watermark names image and region {(mark['SourceImageId'], mark['SourceImageRegion'])!r}"
    )

    copy = ec2.copy_image(
        Name=ctx.unique_name("sim2real-wm-copy-"), SourceImageId=source, SourceRegion=ctx.region,
        TagSpecifications=[{"ResourceType": "image", "Tags": tag_list},
                           {"ResourceType": "snapshot", "Tags": tag_list}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=copy: _drop_image(ec2, i), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", copy) and copy != source, f"CopyImage returned {copy!r}"
    _poll(lambda: _image(ec2, copy)["State"], lambda s: s == "available", "the copy available",
          _budget(ctx, 900.0))

    on_copy = _poll(lambda: _marks(ec2, copy), lambda m: key in m, "the watermark on the copy",
                    _budget(ctx, 120.0))
    assert set(on_copy) == {key}, f"the copy lists watermarks {sorted(on_copy)!r}"
    assert (on_copy[key]["SourceImageId"], on_copy[key]["SourceImageRegion"]) == (source, ctx.region), (
        f"the copy's watermark names {(on_copy[key]['SourceImageId'], on_copy[key]['SourceImageRegion'])!r}, "
        "not the image it was first attached to"
    )
    both = _poll(lambda: _carrying(ec2, key), lambda ids: ids == {source, copy},
                 "the watermark filter finding both images", _budget(ctx, 120.0))
    assert both == {source, copy}, f"the filter found {sorted(both)!r}"

    detached = ec2.detach_image_watermark(ImageId=source, WatermarkKey=key)
    assert detached["Return"] is True, f"DetachImageWatermark answered {detached!r}"
    _poll(lambda: _marks(ec2, source), lambda m: m == {}, "the source without watermarks", _budget(ctx, 120.0))
    kept = _marks(ec2, copy)
    assert set(kept) == {key}, f"detaching from the source changed the copy's watermarks to {sorted(kept)!r}"
    left = _poll(lambda: _carrying(ec2, key), lambda ids: ids == {copy},
                 "the watermark filter finding only the copy", _budget(ctx, 120.0))
    assert left == {copy}, f"after the detach the filter found {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
