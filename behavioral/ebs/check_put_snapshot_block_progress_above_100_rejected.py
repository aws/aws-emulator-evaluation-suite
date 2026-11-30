"""put-snapshot-block-progress-above-100-rejected."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-snapshot-block-progress-above-100-rejected"
GROUP = "block-writes"
SERVICES = ["ebs"]

_BYTES = 524288
_ACCEPTED_INDEX = 0
_REFUSED_INDEX = 9


def _hash64(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")


def _refusal_of(request):
    """(code, message) of the refusal; a request that succeeds fails the check."""
    try:
        reply = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the write was expected to be refused; it returned {reply!r}")


def _cleanup_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _until_settled(ctx, ec2, snapshot_id: str) -> str:
    left = ctx.time_left()
    allowance = 600.0 if left is None else min(600.0, max(30.0, left - 60.0))
    end = time.monotonic() + allowance
    latest = None
    while time.monotonic() < end:
        latest = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if latest != "pending":
            return latest
        time.sleep(2)
    raise AssertionError(f"snapshot remained {latest!r} through the wait")


def _blocks_once_visible(ctx, ebs, snapshot_id: str, **extra) -> dict:
    """ListSnapshotBlocks, polled while the sealed snapshot is not yet visible to the block API."""
    left = ctx.time_left()
    span = 300.0 if left is None else min(300.0, max(30.0, left - 30.0))
    until = time.monotonic() + span
    while True:
        try:
            return ebs.list_snapshot_blocks(SnapshotId=snapshot_id, **extra)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > until:
                raise
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutSnapshotBlock accepts Progress 100 and refuses Progress 101 with ValidationException;
    the refused block is never stored, so the sealed snapshot lists only the accepted one.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ebs-progress-")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _cleanup_snapshot(ec2, sid))

    kept = os.urandom(_BYTES)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=_ACCEPTED_INDEX, BlockData=kept, DataLength=_BYTES,
        Checksum=_hash64(kept), ChecksumAlgorithm="SHA256", Progress=100,
    )

    rejected = os.urandom(_BYTES)
    got = _refusal_of(lambda: ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=_REFUSED_INDEX, BlockData=rejected, DataLength=_BYTES,
        Checksum=_hash64(rejected), ChecksumAlgorithm="SHA256", Progress=101,
    ))
    over = (
        "1 validation error detected: Value '101' at 'progress' failed to satisfy constraint: "
        "Member must have value less than or equal to 100"
    )
    assert got == ("ValidationException", over), f"Progress 101 answered {got!r}"

    state = ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=1)["Status"]
    assert state in ("pending", "completed"), f"completion answered {state!r}"
    final = _until_settled(ctx, ec2, snapshot_id)
    assert final == "completed", f"the snapshot with one accepted block ended {final!r}"

    listed = [b["BlockIndex"] for b in _blocks_once_visible(ctx, ebs, snapshot_id).get(
        "Blocks", [])]
    assert listed == [_ACCEPTED_INDEX], (
        f"sealed snapshot lists {listed!r}; the Progress-101 block at {_REFUSED_INDEX} must be absent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
