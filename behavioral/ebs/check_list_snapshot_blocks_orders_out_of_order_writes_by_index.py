"""list-snapshot-blocks-orders-out-of-order-writes-by-index."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-snapshot-blocks-orders-out-of-order-writes-by-index"
GROUP = "data-plane"
# ec2 only observes snapshot state and deletes the snapshots.
SERVICES = ["ebs"]

_BLOCK_BYTES = 524288
_VOLUME_GIB = 1
# Written in this order, which is neither ascending nor descending.
_PARENT_ORDER = (1500, 3, 700, 0)
# 1500 is overwritten; 1000 and 2 are new and land between inherited blocks.
_CHILD_ORDER = (1000, 2, 1500)
_STATE_WAIT_S = 240.0
_LIST_WAIT_S = 90.0
_TEARDOWN_WAIT_S = 120.0


def _hash(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _fill(ebs, ec2, snapshot_id: str, order: tuple, blocks: dict) -> None:
    """Write the blocks in ``order``, complete the snapshot and poll EC2 until it is completed."""
    for index in order:
        data = blocks[index]
        ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
            Checksum=_hash(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=len(order))
    limit = time.monotonic() + _STATE_WAIT_S
    state = None
    while time.monotonic() < limit:
        try:
            state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        except ClientError as exc:
            # The direct-API snapshot can take a moment to appear in EC2.
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise
            state = "not visible"
        if state == "completed":
            return
        assert state != "error", "a snapshot entered the error state instead of completed"
        time.sleep(2)
    raise AssertionError(f"a snapshot was still {state!r} after {_STATE_WAIT_S:.0f}s")


def _sequence(fetch, key: str) -> list:
    """Every entry under ``key`` across all pages, in the order served, once the snapshot is readable."""
    limit = time.monotonic() + _LIST_WAIT_S
    while True:
        try:
            served: list = []
            token = None
            while True:
                page = fetch(NextToken=token) if token else fetch()
                served.extend(page[key])
                token = page.get("NextToken")
                if not token:
                    return served
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > limit:
                raise AssertionError(f"the snapshot was still not listable after {_LIST_WAIT_S:.0f}s") from exc
            time.sleep(2)


def _purge(ebs, ec2, snapshot_id: str) -> None:
    """Seal an open snapshot, wait until it leaves pending, then delete it."""
    try:
        if ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"] == "pending":
            ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=0)
        limit = time.monotonic() + _TEARDOWN_WAIT_S
        while ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"] == "pending":
            if time.monotonic() > limit:
                raise AssertionError(f"snapshot still pending after {_TEARDOWN_WAIT_S:.0f}s")
            time.sleep(2)
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _start_child(ebs, parent: str, label: str, tagset: list) -> str:
    """StartSnapshot on ``parent``, retried while the direct APIs still see the parent as incomplete."""
    token = f"{label}-child"
    delay = 1.0
    for _ in range(10):
        try:
            return ebs.start_snapshot(
                VolumeSize=_VOLUME_GIB, ParentSnapshotId=parent, Description=label, Tags=tagset,
                ClientToken=token,
            )["SnapshotId"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or not message.endswith("is not complete."):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("StartSnapshot still saw the completed parent as incomplete after 10 attempts")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListSnapshotBlocks and ListChangedBlocks serve blocks in ascending BlockIndex whatever order
    they were written in, and a child's listing interleaves inherited and new blocks by index.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_ListSnapshotBlocks.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-order-")
    tagset = [{"Key": "sim2real", "Value": label}]
    parent_data = {i: os.urandom(_BLOCK_BYTES) for i in _PARENT_ORDER}
    child_data = {i: os.urandom(_BLOCK_BYTES) for i in _CHILD_ORDER}

    parent = ebs.start_snapshot(VolumeSize=_VOLUME_GIB, Description=label, Tags=tagset)["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _purge(ebs, ec2, sid))
    _fill(ebs, ec2, parent, _PARENT_ORDER, parent_data)

    listed = [b["BlockIndex"] for b in _sequence(
        lambda **kw: ebs.list_snapshot_blocks(SnapshotId=parent, **kw), "Blocks")]
    assert listed == sorted(_PARENT_ORDER), (
        f"blocks written in order {list(_PARENT_ORDER)!r} were listed as {listed!r}, "
        f"expected ascending {sorted(_PARENT_ORDER)!r}"
    )

    child = _start_child(ebs, parent, label, tagset)
    ctx.on_cleanup(lambda sid=child: _purge(ebs, ec2, sid))
    _fill(ebs, ec2, child, _CHILD_ORDER, child_data)

    child_blocks = _sequence(lambda **kw: ebs.list_snapshot_blocks(SnapshotId=child, **kw), "Blocks")
    child_listed = [b["BlockIndex"] for b in child_blocks]
    union = sorted(set(_PARENT_ORDER) | set(_CHILD_ORDER))
    assert child_listed == union, (
        f"the child listed {child_listed!r}, expected inherited and new blocks in ascending order {union!r}"
    )

    changed = [b["BlockIndex"] for b in _sequence(
        lambda **kw: ebs.list_changed_blocks(FirstSnapshotId=parent, SecondSnapshotId=child, **kw),
        "ChangedBlocks")]
    assert changed == sorted(_CHILD_ORDER), (
        f"the diff listed {changed!r}, expected the child's writes in ascending order {sorted(_CHILD_ORDER)!r}"
    )

    tokens = {b["BlockIndex"]: b["BlockToken"] for b in child_blocks}
    for index, expected in ((700, parent_data[700]), (1500, child_data[1500]), (2, child_data[2])):
        served = ebs.get_snapshot_block(SnapshotId=child, BlockIndex=index, BlockToken=tokens[index])
        body = served["BlockData"].read()
        assert body == expected, (
            f"child block {index} served sha256 {_hash(body)}, expected sha256 {_hash(expected)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
