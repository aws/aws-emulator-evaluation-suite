"""put-snapshot-block-rewrite-same-index-serves-last-write."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-snapshot-block-rewrite-same-index-serves-last-write"
GROUP = "block-writes"
SERVICES = ["ebs"]

_LEN = 524288
_INDEX = 4


def _sum(chunk: bytes) -> str:
    return base64.b64encode(hashlib.sha256(chunk).digest()).decode("ascii")


def _discard(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _final_state(ctx, ec2, snapshot_id: str) -> str:
    left = ctx.time_left()
    span = 600.0 if left is None else min(600.0, max(30.0, left - 60.0))
    until = time.monotonic() + span
    current = None
    while time.monotonic() < until:
        current = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if current != "pending":
            return current
        time.sleep(2)
    raise AssertionError(f"snapshot still {current!r} when the wait ended")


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
    """A second PutSnapshotBlock to the same index of a pending snapshot replaces the first: the
    sealed snapshot lists that index once and serves only the second write's bytes and checksum.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ebs-rewrite-")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _discard(ec2, sid))

    earlier = os.urandom(_LEN)
    later = os.urandom(_LEN)
    for chunk in (earlier, later):
        ack = ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=_INDEX, BlockData=chunk, DataLength=_LEN,
            Checksum=_sum(chunk), ChecksumAlgorithm="SHA256",
        )
        assert ack["Checksum"] == _sum(chunk), f"write acknowledged checksum {ack['Checksum']!r}"

    status = ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=1)["Status"]
    assert status in ("pending", "completed"), f"completion answered {status!r}"
    settled = _final_state(ctx, ec2, snapshot_id)
    assert settled == "completed", f"one distinct rewritten block left the snapshot {settled!r}"

    blocks = _blocks_once_visible(ctx, ebs, snapshot_id).get("Blocks", [])
    assert [b["BlockIndex"] for b in blocks] == [_INDEX], (
        f"sealed snapshot lists {[b['BlockIndex'] for b in blocks]!r}, expected [{_INDEX}] once"
    )

    read = ebs.get_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=_INDEX, BlockToken=blocks[0]["BlockToken"]
    )
    served = read["BlockData"].read()
    assert read["Checksum"] == _sum(later), (
        f"served checksum {read['Checksum']!r} is not the second write's"
    )
    assert served == later, (
        "served bytes are the first write's" if served == earlier
        else f"served {len(served)} bytes matching neither write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
