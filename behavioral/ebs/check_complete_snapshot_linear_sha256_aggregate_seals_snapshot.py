"""complete-snapshot-linear-sha256-aggregate-seals-snapshot."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-snapshot-linear-sha256-aggregate-seals-snapshot"
GROUP = "checksums"
SERVICES = ["ebs"]

_BLOCK = 524288
_WRITE_ORDER = (7, 2)


def _b64_sha256(raw: bytes) -> str:
    return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")


def _linear_aggregate(blocks: dict[int, bytes]) -> str:
    """SHA256 over the per-block SHA256 digests, concatenated in ascending block index."""
    joined = b"".join(hashlib.sha256(blocks[i]).digest() for i in sorted(blocks))
    return _b64_sha256(joined)


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _settle(ctx, ec2, snapshot_id: str) -> str:
    """Poll the snapshot until it leaves 'pending'; returns the state it settles in."""
    left = ctx.time_left()
    budget = 600.0 if left is None else min(600.0, max(30.0, left - 60.0))
    deadline = time.monotonic() + budget
    state = None
    while time.monotonic() < deadline:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state != "pending":
            return state
        time.sleep(2)
    raise AssertionError(f"snapshot never left 'pending'; last state {state!r}")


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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteSnapshot with a LINEAR SHA256 aggregate over the written blocks seals the snapshot
    as completed, and every block then reads back with its own checksum and bytes.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ebs-linear-")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _remove_snapshot(ec2, sid))

    blocks = {index: os.urandom(_BLOCK) for index in _WRITE_ORDER}
    for index in _WRITE_ORDER:
        put = ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockData=blocks[index],
            DataLength=_BLOCK, Checksum=_b64_sha256(blocks[index]), ChecksumAlgorithm="SHA256",
        )
        assert put["Checksum"] == _b64_sha256(blocks[index]), (
            f"block {index}: service checksum {put['Checksum']!r} differs from the data's"
        )

    done = ebs.complete_snapshot(
        SnapshotId=snapshot_id, ChangedBlocksCount=len(blocks),
        Checksum=_linear_aggregate(blocks), ChecksumAlgorithm="SHA256",
        ChecksumAggregationMethod="LINEAR",
    )
    assert done["Status"] in ("pending", "completed"), (
        f"CompleteSnapshot answered status {done['Status']!r}"
    )
    final = _settle(ctx, ec2, snapshot_id)
    assert final == "completed", (
        f"a LINEAR SHA256 aggregate of the written blocks left the snapshot {final!r}, "
        "not 'completed'"
    )

    listed = {}
    kwargs = {}
    while True:
        page = _blocks_once_visible(ctx, ebs, snapshot_id, **kwargs)
        for block in page.get("Blocks", []):
            listed[block["BlockIndex"]] = block["BlockToken"]
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    assert sorted(listed) == sorted(blocks), (
        f"completed snapshot lists block indices {sorted(listed)!r}, expected {sorted(blocks)!r}"
    )

    for index, token in listed.items():
        got = ebs.get_snapshot_block(SnapshotId=snapshot_id, BlockIndex=index, BlockToken=token)
        body = got["BlockData"].read()
        assert got["Checksum"] == _b64_sha256(blocks[index]), (
            f"block {index}: read checksum {got['Checksum']!r}, expected the written data's"
        )
        assert body == blocks[index], (
            f"block {index}: read {len(body)} bytes that differ from the {_BLOCK} bytes written"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
