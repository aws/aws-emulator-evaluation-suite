"""list-changed-blocks-newer-snapshot-first-reverses-the-comparison."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-newer-snapshot-first-reverses-the-comparison"
GROUP = "data-plane"
# ec2 only reads the snapshot state and deletes the snapshots.
SERVICES = ["ebs"]

_BLOCK_BYTES = 512 * 1024
_SIZE_GIB = 1
_BASE_WRITES = (3, 9)
_NEXT_WRITES = (9, 20)
_ATTEMPTS = 10


def _snapshot_id(value) -> str:
    """``value`` asserted to be an EBS snapshot id as documented: snap- and 8 or 17 hex digits."""
    assert isinstance(value, str) and re.fullmatch(r"snap-(?:[0-9a-f]{8}|[0-9a-f]{17})", value), (
        f"the snapshot id {value!r} is not snap- followed by 8 or 17 hex digits"
    )
    return value


def _block_token(value) -> str:
    """``value`` asserted to be a block token: 1 to 256 characters of standard or URL-safe base64."""
    assert isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9+/=_-]{1,256}", value), (
        f"the block token {value!r} is not 1 to 256 base64 or base64url characters"
    )
    return value


def _block(generation: str, index: int) -> bytes:
    stamp = f"{generation} write at {index}|".encode()
    return (stamp * (_BLOCK_BYTES // len(stamp) + 1))[:_BLOCK_BYTES]


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _cap(ctx, want_s: float) -> float:
    """``want_s`` cut to the run's remaining time less a margin for teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60))


def _write_and_seal(ebs, snapshot_id: str, generation: str, indexes) -> None:
    for index in indexes:
        data = _block(generation, index)
        ebs.put_snapshot_block(
            SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
            Checksum=_sha256_b64(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=len(indexes))


def _wait_state_completed(ctx, ec2, snapshot_id: str) -> None:
    """Poll DescribeSnapshots until completed; the error state or the deadline fails."""
    deadline = time.monotonic() + _cap(ctx, 300)
    seen = None
    while True:
        try:
            seen = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise
            seen = "not yet described"
        if seen == "completed":
            return
        assert seen != "error", "a sealed snapshot moved to state 'error'"
        if time.monotonic() > deadline:
            raise AssertionError(f"a sealed snapshot stayed {seen!r} until its wait ended")
        time.sleep(2)


def _start_on(ebs, base_id: str, label: str) -> str:
    """StartSnapshot on the sealed base, retried with backoff while the base still reads as unsealed."""
    pause, last = 2.0, None
    for _ in range(_ATTEMPTS):
        try:
            return ebs.start_snapshot(
                VolumeSize=_SIZE_GIB, ParentSnapshotId=base_id, Description=label,
                Tags=[{"Key": "sim2real", "Value": label}],
            )["SnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc.response["Error"].get("Message")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"StartSnapshot on the completed base kept being refused: {last!r}")


def _readable(call):
    """``call()`` retried with backoff while a just-completed snapshot still answers not found."""
    pause = 2.0
    for _ in range(_ATTEMPTS):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("a completed snapshot never became readable")


def _seal_and_delete(ebs, ec2, snapshot_id: str, written: int) -> None:
    """Seal the snapshot if it is still open, wait out pending, then delete it."""
    try:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "pending":
            ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=written)
        deadline = time.monotonic() + 25
        while ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"] == "pending":
            if time.monotonic() > deadline:
                raise AssertionError("the snapshot stayed pending through its teardown wait")
            time.sleep(2)
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _token_roles(page: dict) -> list[tuple]:
    """(index, has FirstBlockToken, has SecondBlockToken) per listed block."""
    return [
        (b["BlockIndex"], "FirstBlockToken" in b, "SecondBlockToken" in b)
        for b in page["ChangedBlocks"]
    ]


def _read(ebs, snapshot_id: str, index: int, token: str) -> bytes:
    return ebs.get_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockToken=token
    )["BlockData"].read()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListChangedBlocks with the newer snapshot first lists the same changed blocks with the token
    roles swapped: a block only the newer one holds carries a FirstBlockToken and no SecondBlockToken,
    and each token reads its own snapshot's bytes.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_ListChangedBlocks.html
    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_ChangedBlock.html
    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-lcbrev-")

    base_id = ebs.start_snapshot(
        VolumeSize=_SIZE_GIB, Description=label, Tags=[{"Key": "sim2real", "Value": label}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=base_id: _seal_and_delete(ebs, ec2, sid, len(_BASE_WRITES)))
    _snapshot_id(base_id)
    _write_and_seal(ebs, base_id, "base", _BASE_WRITES)
    _wait_state_completed(ctx, ec2, base_id)

    next_id = _start_on(ebs, base_id, label)
    ctx.on_cleanup(lambda sid=next_id: _seal_and_delete(ebs, ec2, sid, len(_NEXT_WRITES)))
    _snapshot_id(next_id)
    _write_and_seal(ebs, next_id, "next", _NEXT_WRITES)
    _wait_state_completed(ctx, ec2, next_id)

    rewritten, added = _NEXT_WRITES
    forward = _readable(
        lambda: ebs.list_changed_blocks(FirstSnapshotId=base_id, SecondSnapshotId=next_id)
    )
    want_forward = [(rewritten, True, True), (added, False, True)]
    assert _token_roles(forward) == want_forward, (
        f"base-then-newer listed {_token_roles(forward)!r}, expected {want_forward!r}"
    )

    reverse = ebs.list_changed_blocks(FirstSnapshotId=next_id, SecondSnapshotId=base_id)
    assert not reverse.get("NextToken"), "a two-block comparison issued a NextToken"
    want_reverse = [(rewritten, True, True), (added, True, False)]
    assert _token_roles(reverse) == want_reverse, (
        f"newer-then-base listed {_token_roles(reverse)!r}, expected {want_reverse!r}"
    )

    # The first token now belongs to the newer snapshot and the second to the base.
    by_index = {b["BlockIndex"]: b for b in reverse["ChangedBlocks"]}
    reads = {
        "newer copy of the rewritten block": (
            _read(ebs, next_id, rewritten, _block_token(by_index[rewritten]["FirstBlockToken"])),
            _block("next", rewritten),
        ),
        "base copy of the rewritten block": (
            _read(ebs, base_id, rewritten, _block_token(by_index[rewritten]["SecondBlockToken"])),
            _block("base", rewritten),
        ),
        "block only the newer snapshot holds": (
            _read(ebs, next_id, added, _block_token(by_index[added]["FirstBlockToken"])),
            _block("next", added),
        ),
    }
    for what, (served, written) in reads.items():
        assert served == written, (
            f"the {what} served {len(served)} bytes with sha256 {_sha256_b64(served)}, "
            f"expected the {len(written)} bytes written with sha256 {_sha256_b64(written)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
