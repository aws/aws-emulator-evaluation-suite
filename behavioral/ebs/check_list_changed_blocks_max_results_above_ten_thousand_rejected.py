"""list-changed-blocks-max-results-above-ten-thousand-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-max-results-above-ten-thousand-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLOCK_SIZE = 524288
_CEILING = 10000


def _store(ebs, snapshot_id: str, index: int, seed: str) -> None:
    data = hashlib.sha256(seed.encode()).digest() * (_BLOCK_SIZE // 32)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )


def _purge(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _completed(ec2, snapshot_id: str, budget_s: float = 300.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        if state == "error":
            raise AssertionError("a sealed snapshot entered 'error'")
        if time.monotonic() > deadline:
            raise AssertionError(f"a sealed snapshot was still {state!r} after {budget_s}s")
        time.sleep(2)


def _with_backoff(call, code: str, attempts: int = 8):
    """``call()``, retried while it answers ``code`` before the block store knows the snapshot."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal_of(fn) -> tuple:
    """(code, message, reason) of the refusal; an unexpected success raises with what it listed."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response.get("Reason")
    raise AssertionError(f"expected a refusal, but the diff listed {result.get('ChangedBlocks')!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChangedBlocks with MaxResults 10000, its upper bound, diffs a parent and its child, and
    the same diff with MaxResults 10001 is refused with ValidationException.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    # The SDK's own range check would stop 10001 before it reaches the service.
    raw = ctx.client("ebs", config=Config(parameter_validation=False))

    parent = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-lcbmax-p-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-diff-max-parent"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _purge(ec2, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", parent), (
        f"StartSnapshot returned an id of unexpected shape: {parent!r}")
    _store(ebs, parent, 1, "p-1")
    ebs.complete_snapshot(SnapshotId=parent, ChangedBlocksCount=1)
    _completed(ec2, parent)

    child = _with_backoff(lambda: ebs.start_snapshot(
        VolumeSize=1,
        ParentSnapshotId=parent,
        Description=ctx.unique_name("sim2real-ebs-lcbmax-c-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-diff-max-child"}],
    )["SnapshotId"], "ValidationException")
    ctx.on_cleanup(lambda sid=child: _purge(ec2, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", child), (
        f"StartSnapshot returned an id of unexpected shape: {child!r}")
    _store(ebs, child, 3, "c-3")
    ebs.complete_snapshot(SnapshotId=child, ChangedBlocksCount=1)
    _completed(ec2, child)

    at_ceiling = _with_backoff(lambda: raw.list_changed_blocks(
        FirstSnapshotId=parent, SecondSnapshotId=child, MaxResults=_CEILING),
        "ResourceNotFoundException")
    listed = sorted(b["BlockIndex"] for b in at_ceiling["ChangedBlocks"])
    assert listed == [3], f"MaxResults={_CEILING} listed changed blocks {listed!r}, not [3]"

    over = _CEILING + 1
    got = _refusal_of(lambda: raw.list_changed_blocks(
        FirstSnapshotId=parent, SecondSnapshotId=child, MaxResults=over))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'maxResults' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_CEILING}",
        None,
    )
    assert got == want, f"MaxResults={over} was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
