"""create-volume-from-uncompleted-direct-snapshot-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-volume-from-uncompleted-direct-snapshot-rejected"
GROUP = "snapshot-lifecycle"
SERVICES = ["ebs", "ec2"]

BLOCK_BYTES = 524288
SNAP_FORM = r"snap-[0-9a-f]{17}"
VOL_FORM = r"vol-[0-9a-f]{17}"


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what: str, limit_s: float):
    """Read, then every 2 s, until ``done(answer)``; raise quoting the last answer past ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle in {limit_s:.0f}s; last read {answer!r}")
        time.sleep(2)


def _snapshot_state(ec2, snap: str):
    """The snapshot's EC2 state, or None once EC2 no longer knows it."""
    try:
        found = ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return None
        raise
    return found[0]["State"] if found else None


def _retire_snapshot(ebs, ec2, snap: str, written: int) -> None:
    """Seal the snapshot if it is still open, wait for it to leave pending, then delete it."""
    if _snapshot_state(ec2, snap) == "pending":
        ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=written)
    if _until(lambda: _snapshot_state(ec2, snap), lambda s: s != "pending",
              f"snapshot {snap} sealing", 300.0) is None:
        return
    try:
        ec2.delete_snapshot(SnapshotId=snap)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _retire_volume(ec2, vol: str) -> None:
    """Delete the volume and wait until EC2 reports it gone."""
    try:
        ec2.delete_volume(VolumeId=vol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    _until(lambda: [v["State"] for v in ec2.describe_volumes(
               Filters=[{"Name": "volume-id", "Values": [vol]}])["Volumes"]],
           lambda states: states in ([], ["deleted"]), f"volume {vol} removal", 300.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """EC2 refuses to restore a volume from a snapshot the EBS direct APIs still hold open, and
    restores one from the identical request once CompleteSnapshot has sealed it.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/writesnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-xsvc-openrestore-")
    marker = [{"Key": "sim2real", "Value": label}]

    opened = ebs.start_snapshot(VolumeSize=1, Description=label, Tags=marker, ClientToken=label)
    snap = opened["SnapshotId"]
    ctx.on_cleanup(lambda s=snap: _retire_snapshot(ebs, ec2, s, 1))
    assert re.fullmatch(SNAP_FORM, snap), f"StartSnapshot returned SnapshotId {snap!r}"
    assert opened["Status"] == "pending", f"StartSnapshot reported Status {opened['Status']!r}"

    content = (label.encode() * (BLOCK_BYTES // len(label) + 1))[:BLOCK_BYTES]
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=0, BlockData=content, DataLength=BLOCK_BYTES,
        Checksum=base64.b64encode(hashlib.sha256(content).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, f"no available availability zone in {ctx.region}"
    request = {
        "SnapshotId": snap, "AvailabilityZone": zones[0], "VolumeType": "gp3",
        "TagSpecifications": [{"ResourceType": "volume", "Tags": marker}],
    }

    def _restore():
        made = ec2.create_volume(**request)
        ctx.on_cleanup(lambda v=made["VolumeId"]: _retire_volume(ec2, v))
        return made

    refused = _refusal(_restore)
    assert refused == ("IncorrectState", f"Snapshot is in invalid state - {opened['Status']}"), (
        f"CreateVolume from the open snapshot answered {refused!r}"
    )
    restored_from_open = ec2.describe_volumes(
        Filters=[{"Name": "snapshot-id", "Values": [snap]}])["Volumes"]
    assert restored_from_open == [], (
        f"the refused restore left {len(restored_from_open)} volume(s) built from the open snapshot"
    )

    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=1)
    sealed = _until(lambda: _snapshot_state(ec2, snap), lambda s: s != "pending",
                    "snapshot sealing", 900.0)
    assert sealed == "completed", f"the sealed snapshot settled in state {sealed!r}"

    made = _restore()
    vol = made["VolumeId"]
    assert re.fullmatch(VOL_FORM, vol), f"CreateVolume returned VolumeId {vol!r}"
    volume = _until(
        lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0],
        lambda v: v["State"] == "available", "restored volume", 600.0,
    )
    assert (volume["State"], volume["SnapshotId"], volume["Size"], volume["AvailabilityZone"]) == (
        "available", snap, 1, zones[0]
    ), (
        f"the restored volume reads State={volume['State']!r} SnapshotId={volume['SnapshotId']!r} "
        f"Size={volume['Size']!r} AvailabilityZone={volume['AvailabilityZone']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
