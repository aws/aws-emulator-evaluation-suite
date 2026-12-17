"""copied-image-keeps-its-source-after-the-source-is-deregistered."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copied-image-keeps-its-source-after-the-source-is-deregistered"
GROUP = "image-ancestry"
SERVICES = ["ec2"]

# EC2 resource ids: a prefix, then 8 or 17 lowercase hex digits.
_ID_HEX = r"[0-9a-f]{8}([0-9a-f]{9})?"


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}]


def _until(read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _image(ec2, image_id: str) -> dict:
    found = ec2.describe_images(ImageIds=[image_id])["Images"]
    assert len(found) == 1, f"DescribeImages for one owned image returned {len(found)} images"
    return found[0]


def _tagged_snapshots(ec2, name: str) -> list:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [name]}]
    )
    return [s for page in pages for s in page["Snapshots"]]


def _drop_image_and_snapshots(ec2, image_id: str, name: str, budget_s: float) -> None:
    """Deregister the image, then delete every snapshot tagged with its name once none is pending."""
    _ignore_missing(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    snaps = _until(lambda: _tagged_snapshots(ec2, name),
                   lambda ss: all(s["State"] != "pending" for s in ss),
                   f"snapshots of {name} leaving pending", budget_s)
    for snap in snaps:
        _ignore_missing(lambda sid=snap["SnapshotId"]: ec2.delete_snapshot(SnapshotId=sid),
                        "InvalidSnapshot.NotFound")()


def _zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _root_image(ctx, ec2, name: str) -> str:
    """An image registered straight from a snapshot of a fresh, empty 1 GiB volume."""
    vol = ec2.create_volume(AvailabilityZone=_zone(ec2), Size=1, VolumeType="gp3",
                            TagSpecifications=_tags("volume", name))["VolumeId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    assert re.fullmatch("vol-" + _ID_HEX, vol), f"CreateVolume returned a volume id of length {len(vol)} off the vol- shape"
    _until(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
           lambda s: s == "available", f"volume {name} available", 300)
    snap = ec2.create_snapshot(VolumeId=vol, Description=f"sim2real {name}",
                               TagSpecifications=_tags("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_snapshot(SnapshotId=snap), "InvalidSnapshot.NotFound"))
    assert re.fullmatch("snap-" + _ID_HEX, snap), f"CreateSnapshot returned a snapshot id of length {len(snap)} off the snap- shape"
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
           lambda s: s == "completed", f"snapshot of {name} completed", 900)
    image_id = ec2.register_image(
        Name=name, Description=f"sim2real {name}", Architecture="x86_64", VirtualizationType="hvm",
        EnaSupport=True, RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snap, "VolumeType": "gp3", "DeleteOnTermination": True}}],
        TagSpecifications=_tags("image", name),
    )["ImageId"]
    # An image the check already deregistered answers InvalidAMIID.Unavailable to a second deregister.
    ctx.on_cleanup(_ignore_missing(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound",
                                   "InvalidAMIID.Unavailable"))
    assert re.fullmatch("ami-" + _ID_HEX, image_id), f"RegisterImage returned an image id of length {len(image_id)} off the ami- shape"
    _until(lambda: _image(ec2, image_id)["State"], lambda s: s == "available", f"image {name} available", 900)
    return image_id


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A copy keeps naming its source AMI and Region after that source is deregistered,
    while the deregistered source itself can no longer be copied.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-ancestry.html
    """
    ec2 = ctx.client("ec2")
    src_name = ctx.unique_name("sim2real-anc-src-")
    source = _root_image(ctx, ec2, src_name)

    copy_name = ctx.unique_name("sim2real-anc-dup-")
    copy = ec2.copy_image(SourceImageId=source, SourceRegion=ctx.region, Name=copy_name,
                          TagSpecifications=_tags("image", copy_name) + _tags("snapshot", copy_name))["ImageId"]
    ctx.on_cleanup(lambda: _drop_image_and_snapshots(ec2, copy, copy_name, 600))
    assert re.fullmatch("ami-" + _ID_HEX, copy), f"CopyImage returned an image id of length {len(copy)} off the ami- shape"
    assert copy != source, "CopyImage returned the id of the image it copied"
    _until(lambda: _image(ec2, copy)["State"], lambda s: s == "available", f"image {copy_name} available", 1200)
    before = _image(ec2, copy)
    assert (before.get("SourceImageId"), before.get("SourceImageRegion")) == (source, ctx.region), (
        f"the live copy names its source: {before.get('SourceImageId') == source}, "
        f"region {before.get('SourceImageRegion')!r}"
    )

    ec2.deregister_image(ImageId=source)
    _until(lambda: [i["ImageId"] for i in ec2.describe_images(
               Owners=["self"], Filters=[{"Name": "image-id", "Values": [source]}])["Images"]],
           lambda ids: ids == [], f"image {src_name} gone from the owner's list", 300)

    after = _image(ec2, copy)
    assert (after.get("SourceImageId"), after.get("SourceImageRegion")) == (source, ctx.region), (
        f"after the source was deregistered the copy names its source: {after.get('SourceImageId') == source}, "
        f"region {after.get('SourceImageRegion')!r}"
    )
    entry = ec2.get_image_ancestry(ImageId=copy)["ImageAncestryEntries"][0]
    assert (entry["ImageId"], entry.get("SourceImageId")) == (copy, source), (
        f"the copy's first ancestry entry is the copy: {entry['ImageId'] == copy}; "
        f"names the source: {entry.get('SourceImageId') == source}"
    )

    try:
        refused = ec2.copy_image(SourceImageId=source, SourceRegion=ctx.region, Name=copy_name + "-again",
                                 TagSpecifications=_tags("image", copy_name) + _tags("snapshot", copy_name))
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(lambda: _drop_image_and_snapshots(ec2, refused["ImageId"], copy_name, 600))
        raise AssertionError("copying a deregistered image was accepted")
    assert (code, message) == ("InvalidRequest", f"Source AMI {source} not found in region {ctx.region}"), (
        f"copying the deregistered source answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
