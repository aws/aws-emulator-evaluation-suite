"""launch-template-version-inherits-its-source-block-device-snapshot."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-version-inherits-its-source-block-device-snapshot"
GROUP = "launch-template-versions"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; the deadline stays inside the check's budget."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A version created from SourceVersion keeps the source's block device mappings, snapshot
    included; a new BlockDeviceMappings list replaces them whole, and no source means none.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-ltbdm-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "no available availability zone in the region"

    vol_id = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                               TagSpecifications=_labels("volume", name))["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), f"volume id {vol_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=vol_id),
                             "InvalidVolume.NotFound"))
    _until(ctx, lambda: ec2.describe_volumes(VolumeIds=[vol_id])["Volumes"][0]["State"],
           lambda s: s == "available", f"volume {vol_id} available", 300.0)
    snap_id = ec2.create_snapshot(VolumeId=vol_id, Description=f"{name} data",
                                  TagSpecifications=_labels("snapshot", name))["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"snapshot id {snap_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id),
                             "InvalidSnapshot.NotFound"))
    state = _until(ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0],
                   lambda s: s["State"] in ("completed", "error"), f"snapshot {snap_id}", 600.0)
    assert state["State"] == "completed", f"the data snapshot ended as {state!r}"

    from_snapshot = {"DeviceName": "/dev/sdf",
                     "Ebs": {"SnapshotId": snap_id, "VolumeSize": 2, "VolumeType": "gp3",
                             "DeleteOnTermination": True}}
    blank = {"DeviceName": "/dev/sdg", "Ebs": {"VolumeSize": 3, "VolumeType": "gp3"}}
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, TagSpecifications=_labels("launch-template", name),
        LaunchTemplateData={"InstanceType": "t3.micro",
                            "BlockDeviceMappings": [from_snapshot, blank]},
    )["LaunchTemplate"]["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", lt_id), f"launch template id {lt_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    def version(data: dict, **extra) -> int:
        return ec2.create_launch_template_version(
            LaunchTemplateId=lt_id, LaunchTemplateData=data, **extra,
        )["LaunchTemplateVersion"]["VersionNumber"]

    inherited = version({"InstanceType": "t3.small"}, SourceVersion="1")
    replaced = version({"BlockDeviceMappings": [blank]}, SourceVersion="1")
    sourceless = version({"InstanceType": "t3.small"})

    pages = ec2.get_paginator("describe_launch_template_versions").paginate(
        LaunchTemplateId=lt_id)
    stored = {v["VersionNumber"]: v["LaunchTemplateData"]
              for page in pages for v in page["LaunchTemplateVersions"]}
    expected = {
        1: {"InstanceType": "t3.micro", "BlockDeviceMappings": [from_snapshot, blank]},
        inherited: {"InstanceType": "t3.small", "BlockDeviceMappings": [from_snapshot, blank]},
        replaced: {"InstanceType": "t3.micro", "BlockDeviceMappings": [blank]},
        sourceless: {"InstanceType": "t3.small"},
    }
    assert sorted(stored) == [1, 2, 3, 4] == sorted(expected), (
        f"the template lists versions {sorted(stored)!r}; created {sorted(expected)!r}")
    for number in sorted(expected):
        assert stored[number] == expected[number], (
            f"version {number} holds {stored[number]!r}, expected {expected[number]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
