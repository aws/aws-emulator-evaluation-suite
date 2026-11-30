"""put-snapshot-block-to-deleted-snapshot-rejected."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-snapshot-block-to-deleted-snapshot-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLOCK = 512 * 1024


def _payload(seed: str) -> bytes:
    """A deterministic 512 KiB block whose bytes are derived from ``seed``."""
    unit = hashlib.sha256(seed.encode()).digest()
    return unit * (_BLOCK // len(unit))


def _write(ebs, snapshot_id: str, index: int, data: bytes) -> dict:
    return ebs.put_snapshot_block(
        SnapshotId=snapshot_id,
        BlockIndex=index,
        BlockData=data,
        DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _gone_from_ec2(ec2, snapshot_id: str, budget_s: float = 120.0) -> None:
    """Poll DescribeSnapshots until the id is unknown to EC2."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_snapshots(SnapshotIds=[snapshot_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted snapshot still described after {budget_s}s")
        time.sleep(2)


def _refused_write(ebs, snapshot_id: str, index: int, data: bytes, attempts: int = 10):
    """The (code, message, reason) a write to ``snapshot_id`` is refused with.

    The block store keeps accepting writes for a while after EC2 no longer describes the
    snapshot; a bounded backoff waits for the refusal and fails if it never comes.
    """
    accepted = []
    start = time.monotonic()
    for attempt in range(attempts):
        try:
            accepted.append(_write(ebs, snapshot_id, index, data)["Checksum"])
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message"), exc.response.get("Reason")
        time.sleep(min(2 ** attempt, 60))
    waited = time.monotonic() - start
    raise AssertionError(f"{len(accepted)} writes to the deleted snapshot accepted over {waited:.0f}s")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once a pending snapshot is deleted, a block write to it is refused as not found,
    while the same write to the live snapshot beforehand is accepted.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    snap = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-delwrite-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-put-after-delete"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=snap: _drop_snapshot(ec2, sid))

    first = _payload(snap + "/0")
    second = _payload(snap + "/1")
    written = _write(ebs, snap, 0, first)
    want = base64.b64encode(hashlib.sha256(first).digest()).decode()
    assert written["Checksum"] == want, (
        f"the live snapshot acknowledged block 0 with checksum {written['Checksum']!r}, not {want!r}"
    )
    _write(ebs, snap, 1, second)  # the legal neighbour of the refused write, on the live snapshot

    ec2.delete_snapshot(SnapshotId=snap)
    _gone_from_ec2(ec2, snap)

    got = _refused_write(ebs, snap, 2, second)
    assert got == (
        "ResourceNotFoundException",
        f"The snapshot '{snap}' does not exist.",
        "SNAPSHOT_NOT_FOUND",
    ), f"a write to the deleted snapshot was refused with {got!r}"

    try:
        listing = ebs.list_snapshot_blocks(SnapshotId=snap)
    except ClientError as exc:
        err = exc.response["Error"]
        seen = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"the deleted snapshot still lists blocks: {listing.get('Blocks')!r}")
    assert seen == ("ResourceNotFoundException", f"The snapshot '{snap}' does not exist."), (
        f"listing the deleted snapshot's blocks answered {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
