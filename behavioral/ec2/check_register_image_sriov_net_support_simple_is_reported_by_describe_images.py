"""register-image-sriov-net-support-simple-is-reported-by-describe-images."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-sriov-net-support-simple-is-reported-by-describe-images"
GROUP = "image-attributes"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"
_GIB = 1


def _tag_list(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _ignore_missing(call, *missing: str) -> None:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _budget(ctx, s: float) -> float:
    left = ctx.time_left()
    return s if left is None else max(5.0, min(s, left - 30.0))


def _await(read, good, *, budget_s: float, subject: str):
    """Read immediately, then every 2 s, until ``good``; a timeout raises naming ``subject``."""
    limit = time.monotonic() + budget_s
    while True:
        now = read()
        if good(now):
            return now
        if time.monotonic() > limit:
            raise AssertionError(f"{subject}: not reached in {budget_s:.0f}s, last {now!r}")
        time.sleep(2)


def _first_zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"])
    assert zones, "the region lists no available zone"
    return zones[0]


def _snapshot_state(ec2, sid: str) -> str:
    try:
        return ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise
        return "pending"


def _volume_state(ec2, vid: str) -> str:
    try:
        return ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
        return "creating"


def _delete_snapshot(ec2, sid: str) -> None:
    """Delete the snapshot once no registered image holds it any longer."""
    for n in range(9):
        try:
            ec2.delete_snapshot(SnapshotId=sid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            if code != "InvalidSnapshot.InUse" or n == 8:
                raise
        time.sleep(min(2 * 2 ** n, 30))


def _register(ctx, ec2, name: str, snapshot: str, virtualization: str = "hvm", **extra) -> str:
    image = ec2.register_image(
        Name=name, Description="sim2real image attribute", Architecture="x86_64",
        VirtualizationType=virtualization, RootDeviceName=_ROOT,
        BlockDeviceMappings=[{"DeviceName": _ROOT, "Ebs": {
            "SnapshotId": snapshot, "VolumeType": "gp3", "DeleteOnTermination": True}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": _tag_list(name)}], **extra,
    )["ImageId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.deregister_image(ImageId=image),
                                           "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"RegisterImage returned {image!r}"
    return image


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An HVM image registered with SriovNetSupport simple, and its HVM twin registered without it,
    both report 'simple' in DescribeImages, DescribeImageAttribute and the sriov-net-support filter,
    while a paravirtual image registered without it reports no value and the filter leaves it out.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sriov-networking.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sriov-")

    vol = ec2.create_volume(AvailabilityZone=_first_zone(ec2), Size=_GIB, VolumeType="gp3",
                            TagSpecifications=[{"ResourceType": "volume", "Tags": _tag_list(name)}],
                            )["VolumeId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.delete_volume(VolumeId=vol), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol), f"CreateVolume returned {vol!r}"
    _await(lambda: _volume_state(ec2, vol), lambda s: s == "available",
           budget_s=_budget(ctx, 300.0), subject=f"volume {vol} available")
    snap = ec2.create_snapshot(VolumeId=vol, Description="sim2real image root",
                               TagSpecifications=[{"ResourceType": "snapshot", "Tags": _tag_list(name)}],
                               )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, snap))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"CreateSnapshot returned {snap!r}"
    _await(lambda: _snapshot_state(ec2, snap), lambda s: s == "completed",
           budget_s=_budget(ctx, 600.0), subject=f"snapshot {snap} completed")

    with_sriov = _register(ctx, ec2, f"{name}-simple", snap, SriovNetSupport="simple")
    without = _register(ctx, ec2, f"{name}-plain", snap)
    para = _register(ctx, ec2, f"{name}-pv", snap, virtualization="paravirtual")

    def _images():
        try:
            return {i["ImageId"]: i for i in ec2.describe_images(ImageIds=[with_sriov, without, para])["Images"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
                raise
            return {}

    images = _await(_images, lambda d: len(d) == 3 and all(i["State"] == "available" for i in d.values()),
                    budget_s=_budget(ctx, 300.0), subject="all three images available")
    assert images[para]["VirtualizationType"] == "paravirtual", (
        f"the paravirtual registration reports {images[para]['VirtualizationType']!r}")
    assert "SriovNetSupport" not in images[para], (
        f"paravirtual image registered without SriovNetSupport reports {images[para]['SriovNetSupport']!r}")
    assert images[with_sriov].get("SriovNetSupport") == "simple", (
        f"image registered with SriovNetSupport simple reports {images[with_sriov].get('SriovNetSupport')!r}")
    # An HVM registration that omits the member still enables it.
    assert images[without].get("SriovNetSupport") == "simple", (
        f"HVM image registered without SriovNetSupport reports {images[without].get('SriovNetSupport')!r}")

    attr = ec2.describe_image_attribute(ImageId=with_sriov, Attribute="sriovNetSupport")
    assert attr.get("SriovNetSupport", {}).get("Value") == "simple", (
        f"DescribeImageAttribute sriovNetSupport answered {attr.get('SriovNetSupport')!r}")
    plain_attr = ec2.describe_image_attribute(ImageId=without, Attribute="sriovNetSupport")
    assert plain_attr.get("SriovNetSupport", {}).get("Value") == "simple", (
        f"the plain image's sriovNetSupport attribute is {plain_attr.get('SriovNetSupport')!r}")
    pv_attr = ec2.describe_image_attribute(ImageId=para, Attribute="sriovNetSupport")
    assert pv_attr.get("SriovNetSupport", {}) == {}, (
        f"the paravirtual image's sriovNetSupport attribute is {pv_attr.get('SriovNetSupport')!r}")

    def _filtered():
        return {
            i["ImageId"]
            for page in ec2.get_paginator("describe_images").paginate(
                Owners=["self"], Filters=[{"Name": "name", "Values": [f"{name}-*"]},
                                          {"Name": "sriov-net-support", "Values": ["simple"]}])
            for i in page["Images"]
        }

    matched = _await(_filtered, lambda m: m >= {with_sriov, without} or para in m or len(m) > 2,
                     budget_s=_budget(ctx, 120.0), subject="the sriov-net-support filter listing both images")
    assert matched == {with_sriov, without}, (
        f"sriov-net-support=simple matched {sorted(matched)!r}, expected the two HVM images {sorted({with_sriov, without})!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
