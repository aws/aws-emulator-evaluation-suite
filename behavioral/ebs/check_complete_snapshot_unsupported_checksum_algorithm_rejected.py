"""complete-snapshot-unsupported-checksum-algorithm-rejected."""
from __future__ import annotations

import base64
import hashlib
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-snapshot-unsupported-checksum-algorithm-rejected"
GROUP = "checksums"
SERVICES = ["ebs"]

_BLOCK = 524288
_BAD_ALGORITHM = "SHA1"


def _digest(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _refusal(call):
    """(code, message, reason) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response.get("Reason")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _state_after_pending(ctx, ec2, snapshot_id: str) -> str:
    left = ctx.time_left()
    budget = 600.0 if left is None else min(600.0, max(30.0, left - 60.0))
    deadline = time.monotonic() + budget
    state = None
    while time.monotonic() < deadline:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state != "pending":
            return state
        time.sleep(2)
    raise AssertionError(f"snapshot stayed 'pending' past the wait; last state {state!r}")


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
    """CompleteSnapshot naming a checksum algorithm other than SHA256 is refused with
    ValidationException; the snapshot stays open for writes and seals once SHA256 is named.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ebs-algo-")

    snapshot_id = ebs.start_snapshot(
        VolumeSize=1, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _drop(ec2, sid))

    first = os.urandom(_BLOCK)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=0, BlockData=first, DataLength=_BLOCK,
        Checksum=_b64(_digest(first)), ChecksumAlgorithm="SHA256",
    )

    code, message, reason = _refusal(lambda: ebs.complete_snapshot(
        SnapshotId=snapshot_id, ChangedBlocksCount=1,
        Checksum=_b64(_digest(_digest(first))), ChecksumAlgorithm=_BAD_ALGORITHM,
        ChecksumAggregationMethod="LINEAR",
    ))
    expected = (
        f"1 validation error detected: Value '{_BAD_ALGORITHM}' at 'checksumAlgorithm' failed to "
        "satisfy constraint: Member must satisfy enum value set: [SHA256]"
    )
    assert (code, message, reason) == ("ValidationException", expected, None), (
        f"unsupported algorithm {_BAD_ALGORITHM!r} answered {code!r} {message!r} {reason!r}"
    )

    state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
    assert state == "pending", f"refused completion moved the snapshot to {state!r}"

    # The snapshot is still writable: the refused request sealed nothing.
    second = os.urandom(_BLOCK)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=1, BlockData=second, DataLength=_BLOCK,
        Checksum=_b64(_digest(second)), ChecksumAlgorithm="SHA256",
    )

    aggregate = _b64(_digest(_digest(first) + _digest(second)))
    done = ebs.complete_snapshot(
        SnapshotId=snapshot_id, ChangedBlocksCount=2, Checksum=aggregate,
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod="LINEAR",
    )
    assert done["Status"] in ("pending", "completed"), f"completion answered {done['Status']!r}"
    final = _state_after_pending(ctx, ec2, snapshot_id)
    assert final == "completed", f"the SHA256 completion left the snapshot {final!r}"

    listing = _blocks_once_visible(ctx, ebs, snapshot_id)
    indices = sorted(b["BlockIndex"] for b in listing.get("Blocks", []))
    assert indices == [0, 1], f"sealed snapshot lists blocks {indices!r}, expected [0, 1]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
