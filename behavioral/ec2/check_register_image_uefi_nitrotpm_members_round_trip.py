"""register-image-uefi-nitrotpm-members-round-trip."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-uefi-nitrotpm-members-round-trip"
GROUP = "images"
SERVICES = ["ec2"]

_ROOT = "/dev/xvda"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, *, budget_s: float):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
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


def _snapshot_of_a_fresh_volume(ctx, ec2, label: str) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available Availability Zone"
    marker = [{"Key": "sim2real", "Value": label}]
    vol_id = ec2.create_volume(
        AvailabilityZone=zones[0],
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": marker}],
    )["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), f"unexpected volume id {vol_id!r}"
    ctx.on_cleanup(
        _teardown(lambda v=vol_id: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound")
    )
    _wait_for(
        lambda: ec2.describe_volumes(VolumeIds=[vol_id])["Volumes"][0]["State"],
        lambda s: s == "available",
        "source volume available",
        budget_s=180,
    )
    snap_id = ec2.create_snapshot(
        VolumeId=vol_id,
        Description=f"{label} image source",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marker}],
    )["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"unexpected snapshot id {snap_id!r}"
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")
    )
    _wait_for(
        lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        "snapshot completed",
        budget_s=600,
    )
    return snap_id


def _attribute(ec2, image_id: str, name: str, key: str):
    return ec2.describe_image_attribute(ImageId=image_id, Attribute=name).get(key, {}).get("Value")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AMI registered from a snapshot with UEFI boot, NitroTPM, IMDSv2-only, ENA, sriov-net and
    a sized gp3 root mapping reads every one of those members back from DescribeImages, and the
    per-attribute reads of DescribeImageAttribute agree with them.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ami-members-")
    snap_id = _snapshot_of_a_fresh_volume(ctx, ec2, label)

    description = f"UEFI image for {label}"
    image_id = ec2.register_image(
        Name=label,
        Description=description,
        Architecture="x86_64",
        BootMode="uefi",
        TpmSupport="v2.0",
        ImdsSupport="v2.0",
        EnaSupport=True,
        SriovNetSupport="simple",
        VirtualizationType="hvm",
        RootDeviceName=_ROOT,
        BlockDeviceMappings=[
            {
                "DeviceName": _ROOT,
                "Ebs": {
                    "SnapshotId": snap_id,
                    "VolumeSize": 2,
                    "VolumeType": "gp3",
                    "DeleteOnTermination": True,
                },
            }
        ],
        TagSpecifications=[
            {"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    )["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"unexpected image id {image_id!r}"
    ctx.on_cleanup(
        _teardown(lambda i=image_id: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound")
    )

    image = _wait_for(
        lambda: (ec2.describe_images(ImageIds=[image_id])["Images"] or [{}])[0],
        lambda i: i.get("State") == "available",
        "image available",
        budget_s=300,
    )
    expected = {
        "Name": label,
        "Description": description,
        "Architecture": "x86_64",
        "BootMode": "uefi",
        "TpmSupport": "v2.0",
        "ImdsSupport": "v2.0",
        "EnaSupport": True,
        "SriovNetSupport": "simple",
        "VirtualizationType": "hvm",
        "RootDeviceName": _ROOT,
        "RootDeviceType": "ebs",
        "OwnerId": ctx.account,
    }
    got = {k: image.get(k) for k in expected}
    assert got == expected, f"DescribeImages members differ: expected {expected!r}, got {got!r}"

    mappings = image["BlockDeviceMappings"]
    assert [m["DeviceName"] for m in mappings] == [_ROOT], (
        f"expected one mapping at {_ROOT!r}, got {[m.get('DeviceName') for m in mappings]!r}"
    )
    ebs = mappings[0]["Ebs"]
    ebs_got = {k: ebs.get(k) for k in ("SnapshotId", "VolumeSize", "VolumeType", "DeleteOnTermination")}
    ebs_want = {"SnapshotId": snap_id, "VolumeSize": 2, "VolumeType": "gp3", "DeleteOnTermination": True}
    assert ebs_got == ebs_want, f"root mapping differs: expected {ebs_want!r}, got {ebs_got!r}"

    by_attribute = {
        "BootMode": _attribute(ec2, image_id, "bootMode", "BootMode"),
        "TpmSupport": _attribute(ec2, image_id, "tpmSupport", "TpmSupport"),
        "ImdsSupport": _attribute(ec2, image_id, "imdsSupport", "ImdsSupport"),
        "Description": _attribute(ec2, image_id, "description", "Description"),
        "SriovNetSupport": _attribute(ec2, image_id, "sriovNetSupport", "SriovNetSupport"),
    }
    want_attrs = {k: expected[k] for k in by_attribute}
    assert by_attribute == want_attrs, (
        f"DescribeImageAttribute differs: expected {want_attrs!r}, got {by_attribute!r}"
    )

    # Tags written at create become filterable eventually, so the read polls.
    owned = _wait_for(
        lambda: ec2.describe_images(
            Owners=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
        )["Images"],
        lambda imgs: len(imgs) > 0,
        "tag-filtered image listing",
        budget_s=120,
    )
    assert [i["ImageId"] for i in owned] == [image_id], (
        f"a tag-filtered read of owned images should list only the new image; "
        f"got {len(owned)} image(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
