"""list-snapshot-blocks-negative-starting-block-index-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-snapshot-blocks-negative-starting-block-index-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLOCK_SIZE = 524288
_WRITTEN = (0, 4)


def _fill(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest() * (_BLOCK_SIZE // 32)


def _forget(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _sealed(ec2, snapshot_id: str, budget_s: float = 300.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        if state == "error":
            raise AssertionError("the snapshot entered 'error' instead of completing")
        if time.monotonic() > deadline:
            raise AssertionError(f"the snapshot was still {state!r} after {budget_s}s")
        time.sleep(2)


def _indexes(ebs, snapshot_id: str, start: int, attempts: int = 8) -> list:
    """Indexes listed from ``start`` once the block store serves the sealed snapshot."""
    for attempt in range(attempts):
        try:
            page = ebs.list_snapshot_blocks(SnapshotId=snapshot_id, StartingBlockIndex=start)
            return [b["BlockIndex"] for b in page["Blocks"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refused(fn) -> tuple:
    """(code, message, reason) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response.get("Reason")
    raise AssertionError(f"expected a refusal, but the listing succeeded: {result.get('Blocks')!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListSnapshotBlocks lists every written block from StartingBlockIndex 0, its lower bound,
    and refuses StartingBlockIndex -1 with ValidationException rather than listing from 0.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    # The SDK's own range check would stop -1 before it reaches the service.
    raw = ctx.client("ebs", config=Config(parameter_validation=False))

    snap = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-negstart-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-negative-start"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snap: _forget(ec2, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), (
        f"StartSnapshot returned an id of unexpected shape: {snap!r}")

    for index in _WRITTEN:
        data = _fill(f"{snap}/{index}")
        ebs.put_snapshot_block(
            SnapshotId=snap, BlockIndex=index, BlockData=data, DataLength=len(data),
            Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
            ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=len(_WRITTEN))
    _sealed(ec2, snap)

    at_bound = _indexes(raw, snap, 0)
    assert at_bound == list(_WRITTEN), f"StartingBlockIndex=0 listed {at_bound!r}, not {list(_WRITTEN)!r}"

    below = -1
    got = _refused(lambda: raw.list_snapshot_blocks(SnapshotId=snap, StartingBlockIndex=below))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{below}' at 'startingBlockIndex' failed to satisfy "
        "constraint: Member must have value greater than or equal to 0",
        None,
    )
    # A constraint refusal carries no Reason member.
    assert got == want, f"StartingBlockIndex={below} was refused with {got!r}, expected {want!r}"

    after = _indexes(raw, snap, 0)
    assert after == at_bound, f"after the refusal StartingBlockIndex=0 listed {after!r}, not {at_bound!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
