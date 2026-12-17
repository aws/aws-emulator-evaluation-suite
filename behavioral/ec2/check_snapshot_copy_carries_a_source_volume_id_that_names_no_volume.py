"""snapshot-copy-carries-a-source-volume-id-that-names-no-volume."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-copy-carries-a-source-volume-id-that-names-no-volume"
GROUP = "snapshot-copy"
SERVICES = ["ec2"]

_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")
_VOL_ID = re.compile(r"vol-[0-9a-f]{8,17}")


def _tags(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "true"}]}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _snapshot(ec2, snapshot_id: str) -> dict:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


def _until_completed(ec2, snapshot_id: str, budget_s: float) -> dict:
    """Poll a snapshot to `completed`; `error` or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        snap = _snapshot(ec2, snapshot_id)
        if snap["State"] == "completed":
            return snap
        if snap["State"] == "error" or time.monotonic() > deadline:
            raise AssertionError(f"snapshot did not complete: state {snap['State']!r}, "
                                 f"progress {snap.get('Progress')!r}")
        time.sleep(2)


def _until_volume_available(ec2, volume_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
        if state == "available":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"volume stayed {state!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CopySnapshot copy keeps the source's size but not its source volume: its VolumeId differs,
    names no volume, and a volume-id filter on the source volume finds only the original.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CopySnapshot.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-snapcopy-")
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, (left - 120.0) / 2))

    az = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert az, "no available Availability Zone in the Region"

    volume_id = ec2.create_volume(AvailabilityZone=az[0], Size=1, VolumeType="gp3",
                                  TagSpecifications=_tags("volume", name))["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id),
                             "InvalidVolume.NotFound"))
    assert _VOL_ID.fullmatch(volume_id), f"VolumeId has an unexpected shape: {volume_id!r}"
    _until_volume_available(ec2, volume_id, budget)

    source_id = ec2.create_snapshot(VolumeId=volume_id, Description=name,
                                    TagSpecifications=_tags("snapshot", name))["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=source_id),
                             "InvalidSnapshot.NotFound"))
    assert _SNAP_ID.fullmatch(source_id), f"SnapshotId has an unexpected shape: {source_id!r}"
    source = _until_completed(ec2, source_id, budget)
    assert source["VolumeId"] == volume_id, (
        f"the source snapshot must name its volume, got {source['VolumeId']!r}"
    )

    copy_id = ec2.copy_snapshot(SourceRegion=ctx.region, SourceSnapshotId=source_id,
                                Description=name + "-copy",
                                TagSpecifications=_tags("snapshot", name + "-copy"))["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=copy_id),
                             "InvalidSnapshot.NotFound"))
    assert _SNAP_ID.fullmatch(copy_id) and copy_id != source_id, (
        f"the copy needs a new snapshot id of its own, got {copy_id!r}"
    )
    copy = _until_completed(ec2, copy_id, budget)

    assert copy["VolumeSize"] == source["VolumeSize"] == 1, (
        f"the copy must keep the source size: copy {copy['VolumeSize']!r}, "
        f"source {source['VolumeSize']!r}"
    )
    assert copy["Description"] == name + "-copy", f"copy description was {copy['Description']!r}"
    copy_volume = copy["VolumeId"]
    assert _VOL_ID.fullmatch(copy_volume) and copy_volume != volume_id, (
        f"the copy's VolumeId must be a volume id other than the source volume, got {copy_volume!r}"
    )

    # The copy's volume id is a placeholder: no volume in the account answers to it.
    code, message = _error(lambda: ec2.describe_volumes(VolumeIds=[copy_volume]))
    assert (code, message) == ("InvalidVolume.NotFound",
                               f"The volume '{copy_volume}' does not exist."), (
        f"describing the copy's VolumeId gave {(code, message)!r}"
    )

    by_volume = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "volume-id", "Values": [volume_id]}])
    found = {s["SnapshotId"] for page in by_volume for s in page["Snapshots"]}
    assert found == {source_id}, (
        f"a volume-id filter on the source volume must find only the original, got {sorted(found)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
