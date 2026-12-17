"""start-snapshot-naming-a-parent-ec2-deleted-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-naming-a-parent-ec2-deleted-rejected"
GROUP = "lineage"
SERVICES = ["ebs", "ec2"]

_BLOCK_BYTES = 512 * 1024
_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")


def _payload(seed: str) -> bytes:
    """One full block of bytes derived from ``seed``, so each run writes different data."""
    unit = hashlib.sha256(seed.encode()).digest()
    return unit * (_BLOCK_BYTES // len(unit))


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _put(ebs, snapshot_id: str, index: int, data: bytes) -> None:
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=_b64_sha256(data), ChecksumAlgorithm="SHA256",
    )


def _settled(ec2, snapshot_id: str, budget_s: float) -> dict:
    """Read the snapshot until EC2 reports it completed; an error state or the deadline raises."""
    deadline = time.monotonic() + budget_s
    while True:
        snap = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
        if snap["State"] == "completed":
            return snap
        if snap["State"] == "error":
            raise AssertionError(f"snapshot reached state 'error': {snap.get('StateMessage')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot still {snap['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _seal(ebs, snapshot_id: str) -> None:
    """Complete a direct-API snapshot left open; completing a completed one is a no-op."""
    try:
        ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _discard_snapshot(ec2, snapshot_id: str) -> None:
    """Wait until the snapshot is no longer pending, then delete it through EC2."""
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            snaps = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if not snaps or snaps[0]["State"] in ("completed", "error"):
            break
        time.sleep(2)
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _start(ctx, ebs, ec2, description: str, parent: str | None = None) -> str:
    """Start a 1 GiB direct-API snapshot, registering its seal and delete at once."""
    kwargs = {"ParentSnapshotId": parent} if parent else {}
    for attempt in range(10):
        try:
            snapshot_id = ebs.start_snapshot(
                VolumeSize=1, Description=description, Timeout=60,
                Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs,
            )["SnapshotId"]
            break
        except ClientError as exc:
            # EBS may still see a parent EC2 already reports completed as open.
            settling = exc.response["Error"].get("Message") == (
                f"Source snapshot ({parent}) is not complete."
            )
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda sid=snapshot_id: _discard_snapshot(ec2, sid))
    ctx.on_cleanup(lambda sid=snapshot_id: _seal(ebs, sid))
    assert _SNAP_ID.fullmatch(snapshot_id), f"StartSnapshot returned id {snapshot_id!r}"
    return snapshot_id

def _refused_as_parent(ctx, ebs, ec2, parent: str, description: str):
    """Start a snapshot on ``parent`` until EBS refuses it, bounded; return that (code, message)
    and the ids of any snapshots accepted first, each sealed and deleted in cleanup, since EBS
    may still accept a parent EC2 no longer describes."""
    accepted_ids: set = set()
    for attempt in range(10):
        try:
            accepted = ebs.start_snapshot(
                VolumeSize=1, ParentSnapshotId=parent, Description=description, Timeout=60,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["SnapshotId"]
        except ClientError as exc:
            error = exc.response["Error"]
            return (error["Code"], error.get("Message", "")), accepted_ids
        accepted_ids.add(accepted)
        ctx.on_cleanup(lambda sid=accepted: _discard_snapshot(ec2, sid))
        ctx.on_cleanup(lambda sid=accepted: _seal(ebs, sid))
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("StartSnapshot still accepted the deleted parent after 10 attempts")


def _gone_through_ec2(ec2, snapshot_id: str, budget_s: float):
    """Poll DescribeSnapshots until the deleted snapshot is refused; return that (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_snapshots(SnapshotIds=[snapshot_id])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"the snapshot still describes {budget_s:.0f}s after DeleteSnapshot")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once EC2 deletes a completed snapshot, EBS StartSnapshot refuses it as a parent with
    ResourceNotFoundException, while the same parent was accepted before the delete.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_StartSnapshot.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    wait_s = max(60.0, min(400.0, (left - 240.0) / 2))

    run_name = ctx.unique_name("sim2real-xsvc-orphan-")
    data = _payload(run_name)

    parent_id = _start(ctx, ebs, ec2, f"{run_name} parent")
    _put(ebs, parent_id, 4, data)
    ebs.complete_snapshot(SnapshotId=parent_id, ChangedBlocksCount=1)
    _settled(ec2, parent_id, wait_s)

    child_id = _start(ctx, ebs, ec2, f"{run_name} child", parent=parent_id)
    ebs.complete_snapshot(SnapshotId=child_id, ChangedBlocksCount=0)
    _settled(ec2, child_id, wait_s)
    listed = [b["BlockIndex"] for b in ebs.list_snapshot_blocks(SnapshotId=parent_id)["Blocks"]]
    assert listed == [4], f"the live parent lists block indices {listed!r}, expected [4]"

    _discard_snapshot(ec2, child_id)
    ec2.delete_snapshot(SnapshotId=parent_id)
    gone = _gone_through_ec2(ec2, parent_id, 120.0)
    assert gone == ("InvalidSnapshot.NotFound", f"The snapshot '{parent_id}' does not exist."), (
        f"DescribeSnapshots of the deleted parent answered {gone!r}"
    )

    refused, accepted_ids = _refused_as_parent(ctx, ebs, ec2, parent_id, f"{run_name} orphan")
    assert refused == ("ResourceNotFoundException", f"The snapshot '{parent_id}' does not exist."), (
        f"StartSnapshot naming the deleted parent answered {refused!r}"
    )
    orphans: set = set()
    for page in ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "description", "Values": [f"{run_name} orphan"]}]
    ):
        orphans.update(s["SnapshotId"] for s in page["Snapshots"])
    assert orphans <= accepted_ids, f"the refused StartSnapshot left {len(orphans - accepted_ids)} snapshot(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
