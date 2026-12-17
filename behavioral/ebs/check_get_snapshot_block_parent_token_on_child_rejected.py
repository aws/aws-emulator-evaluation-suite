"""get-snapshot-block-parent-token-on-child-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-snapshot-block-parent-token-on-child-rejected"
GROUP = "block-read-rejection"
SERVICES = ["ebs"]

_BLOCK = 524288  # the EBS direct API block size in bytes
_SNAPSHOT_ID = re.compile(r"snap-[0-9a-f]{8,17}")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{1,256}")
_SHARED = 4
_OWN = 9


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _store(ebs, snapshot_id: str, index: int, data: bytes) -> None:
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=_digest(data), ChecksumAlgorithm="SHA256",
    )


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30.0))


def _await_completed(ctx, ec2, snapshot_id: str) -> None:
    """Poll EC2 until the sealed snapshot reports 'completed'."""
    end = _deadline(ctx, 240.0)
    state = None
    while time.monotonic() < end:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        if state == "error":
            raise AssertionError("snapshot reached state 'error' after CompleteSnapshot")
        time.sleep(2)
    raise AssertionError(f"snapshot never reached 'completed'; last state {state!r}")


def _open_child(ebs, parent_id: str, description: str) -> str:
    """StartSnapshot on the parent, retried while the direct API still calls the parent incomplete."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ebs.start_snapshot(
                VolumeSize=1, ParentSnapshotId=parent_id, Description=description,
                Tags=[{"Key": "sim2real", "Value": "ebs-token-parent-on-child"}],
            )["SnapshotId"]
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = (err["Code"] == "ValidationException"
                       and err.get("Message") == f"Source snapshot ({parent_id}) is not complete.")
            if not waiting or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _tokens(ctx, ebs, snapshot_id: str) -> dict[int, str]:
    """Index -> token from one ListSnapshotBlocks, polled until the sealed snapshot is served."""
    end = _deadline(ctx, 180.0)
    while True:
        try:
            listing = ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > end:
                raise
        time.sleep(2)
    tokens = {b["BlockIndex"]: b.get("BlockToken") for b in listing["Blocks"]}
    for index, token in tokens.items():
        assert isinstance(token, str) and _TOKEN.fullmatch(token), (
            f"block {index} was listed with BlockToken {token!r}, not a 1-256 character base64 token"
        )
    return tokens


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the read was served where a refusal was expected: {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A block token is bound to the snapshot that listed it: the parent's token for a block the
    child inherits is refused on the child, which reads that block only under its own token.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    parent_id = ebs.start_snapshot(
        VolumeSize=1,
        Tags=[{"Key": "sim2real", "Value": "ebs-token-parent-on-child"}],
        Description=ctx.unique_name("sim2real-ebs-tokpar-"),
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent_id: _remove_snapshot(ec2, sid))
    assert _SNAPSHOT_ID.fullmatch(parent_id), f"StartSnapshot returned SnapshotId {parent_id!r}"
    inherited = bytes(range(128, 256)) * (_BLOCK // 128)
    _store(ebs, parent_id, _SHARED, inherited)
    ebs.complete_snapshot(SnapshotId=parent_id, ChangedBlocksCount=1)
    _await_completed(ctx, ec2, parent_id)

    child_id = _open_child(ebs, parent_id, ctx.unique_name("sim2real-ebs-tokkid-"))
    ctx.on_cleanup(lambda sid=child_id: _remove_snapshot(ec2, sid))
    assert _SNAPSHOT_ID.fullmatch(child_id), f"StartSnapshot returned SnapshotId {child_id!r}"
    assert child_id != parent_id, "the incremental snapshot reused its parent's SnapshotId"
    _store(ebs, child_id, _OWN, b"\x3c" * _BLOCK)
    ebs.complete_snapshot(SnapshotId=child_id, ChangedBlocksCount=1)
    _await_completed(ctx, ec2, child_id)

    parent_tokens = _tokens(ctx, ebs, parent_id)
    child_tokens = _tokens(ctx, ebs, child_id)
    assert sorted(parent_tokens) == [_SHARED], f"the parent lists indexes {sorted(parent_tokens)!r}"
    assert sorted(child_tokens) == [_SHARED, _OWN], (
        f"the child lists indexes {sorted(child_tokens)!r}, expected the inherited {_SHARED} "
        f"and its own {_OWN}"
    )

    via_child = ebs.get_snapshot_block(
        SnapshotId=child_id, BlockIndex=_SHARED, BlockToken=child_tokens[_SHARED],
    )["BlockData"].read()
    assert via_child == inherited, "the child's own token does not read the inherited block intact"

    parent_token = parent_tokens[_SHARED]
    assert parent_token != child_tokens[_SHARED], (
        f"parent and child listed one and the same token for the inherited block {_SHARED}"
    )
    refused = _refusal(lambda: ebs.get_snapshot_block(
        SnapshotId=child_id, BlockIndex=_SHARED, BlockToken=parent_token,
    ))
    got = (refused.response["Error"]["Code"], refused.response["Error"].get("Message"))
    assert got == ("ValidationException", f"The block token {parent_token} is invalid."), (
        f"reading the child's inherited block {_SHARED} with the parent's token answered {got!r}"
    )
    reason = refused.response.get("Reason")
    assert reason == "INVALID_BLOCK_TOKEN", f"the refusal carried Reason {reason!r}"

    via_parent = ebs.get_snapshot_block(
        SnapshotId=parent_id, BlockIndex=_SHARED, BlockToken=parent_token,
    )["BlockData"].read()
    assert via_parent == inherited, (
        "after the refusal on the child, the parent's token no longer reads its own block intact"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
