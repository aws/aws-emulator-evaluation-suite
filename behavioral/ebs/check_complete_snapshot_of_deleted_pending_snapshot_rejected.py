"""complete-snapshot-of-deleted-pending-snapshot-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-snapshot-of-deleted-pending-snapshot-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_SIZE = 524288
_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")


def _bytes_for(tag: str) -> bytes:
    """A block's worth of bytes cycling through the MD5 digest of ``tag``."""
    piece = hashlib.md5(tag.encode()).digest()
    return piece * (_SIZE // len(piece))


def _put(ebs, snapshot_id: str, index: int, data: bytes) -> None:
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )


def _remove(ec2, snapshot_id: str) -> None:
    """Delete the snapshot; an id EC2 no longer knows needs nothing more."""
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _ec2_state(ec2, snapshot_id: str) -> str:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]


def _until_completed(ec2, snapshot_id: str, limit_s: float = 600.0) -> str:
    stop = time.monotonic() + limit_s
    while True:
        state = _ec2_state(ec2, snapshot_id)
        if state in ("completed", "error") or time.monotonic() > stop:
            return state
        time.sleep(2)


def _until_unknown(ec2, snapshot_id: str, limit_s: float = 180.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        try:
            _ec2_state(ec2, snapshot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        assert time.monotonic() < stop, f"the deleted snapshot was still described after {limit_s}s"
        time.sleep(2)


def _complete_refused(ebs, snapshot_id: str, limit_s: float) -> tuple:
    """(code, message, reason) CompleteSnapshot is refused with after the delete, twice alike.

    EBS direct APIs learn of an EC2 snapshot deletion asynchronously and keep accepting
    CompleteSnapshot for a while after EC2 answers not found, so calls are polled (at most 9,
    within ``limit_s``); acceptance at the deadline, or after a refusal, fails the check.
    """
    stop = time.monotonic() + limit_s
    refusals = []
    for n in range(9):
        try:
            ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=1)
        except ClientError as exc:
            err = exc.response["Error"]
            refusals.append((err["Code"], err.get("Message"), exc.response.get("Reason")))
            if len(refusals) == 2:
                assert refusals[0] == refusals[1], f"the repeat refusal differs: {refusals!r}"
                return refusals[0]
            continue
        assert not refusals, f"CompleteSnapshot was accepted again after refusing with {refusals[0]!r}"
        assert time.monotonic() < stop, (
            f"CompleteSnapshot of the deleted snapshot was still accepted {limit_s:.0f}s after the delete"
        )
        time.sleep(min(5 * 2 ** n, 60))
    raise AssertionError(f"CompleteSnapshot of the deleted snapshot was accepted on every call: {refusals!r}")


def _cap(ctx, ceiling_s: float) -> float:
    """A poll deadline no later than the check's remaining budget allows."""
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 45.0))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Sealing a pending snapshot that was deleted before completion is refused as not found,
    while its twin, written the same way and left in place, seals to completed.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-seal-gone-")

    twin = ebs.start_snapshot(
        VolumeSize=1, Description=label + "-kept",
        Tags=[{"Key": "sim2real", "Value": "ebs-seal-deleted"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=twin: _remove(ec2, sid))
    assert _SNAP_ID.fullmatch(twin), f"StartSnapshot returned an id of length {len(twin)} off the snap- form"
    doomed = ebs.start_snapshot(
        VolumeSize=1, Description=label + "-dropped",
        Tags=[{"Key": "sim2real", "Value": "ebs-seal-deleted"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=doomed: _remove(ec2, sid))
    assert _SNAP_ID.fullmatch(doomed), f"StartSnapshot returned an id of length {len(doomed)} off the snap- form"
    assert doomed != twin, "two StartSnapshot calls returned the same snapshot id"

    _put(ebs, twin, 3, _bytes_for(twin))
    _put(ebs, doomed, 3, _bytes_for(doomed))

    ec2.delete_snapshot(SnapshotId=doomed)
    _until_unknown(ec2, doomed, _cap(ctx, 180.0))

    got = _complete_refused(ebs, doomed, _cap(ctx, 300.0))
    assert got == (
        "ResourceNotFoundException",
        f"The snapshot '{doomed}' does not exist.",
        "SNAPSHOT_NOT_FOUND",
    ), f"completing the deleted pending snapshot answered {got!r}"

    kept = ebs.complete_snapshot(SnapshotId=twin, ChangedBlocksCount=1)
    assert kept["Status"] in {"pending", "completed"}, f"the twin's CompleteSnapshot answered {kept!r}"
    final = _until_completed(ec2, twin, _cap(ctx, 600.0))
    assert final == "completed", f"the twin snapshot ended {final!r}, not 'completed'"

    try:
        described = ec2.describe_snapshots(SnapshotIds=[doomed])["Snapshots"]
    except ClientError as exc:
        seen = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused snapshot is described again: {described!r}")
    assert seen == "InvalidSnapshot.NotFound", f"describing the refused snapshot answered {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
