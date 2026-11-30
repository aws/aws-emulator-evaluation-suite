"""child-snapshot-serves-inherited-block-after-parent-deleted."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "child-snapshot-serves-inherited-block-after-parent-deleted"
GROUP = "data-plane"
SERVICES = ["ebs"]

_SIZE = 524288


def _content(tag: str) -> bytes:
    """A 512 KiB block filled with the SHA-512 of ``tag``, distinct per tag."""
    seed = hashlib.sha512(tag.encode()).digest()
    return seed * (_SIZE // len(seed))


def _sha(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _store(ebs, snapshot_id: str, index: int, data: bytes) -> None:
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=_sha(data), ChecksumAlgorithm="SHA256",
    )


def _discard(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _sealed(ec2, snapshot_id: str, budget_s: float = 300.0) -> None:
    """Wait for EC2 to report the snapshot ``completed``; ``error`` fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        assert state != "error", "a sealed snapshot entered the error state"
        assert time.monotonic() < deadline, f"snapshot still {state!r} after {budget_s}s"
        time.sleep(2)


def _tokens(ebs, snapshot_id: str, attempts: int = 10) -> dict:
    """BlockIndex -> BlockToken over every page, once the block store serves the snapshot."""
    for attempt in range(attempts):
        try:
            out, token = {}, None
            while True:
                page = ebs.list_snapshot_blocks(
                    SnapshotId=snapshot_id, **({"NextToken": token} if token else {})
                )
                out.update({b["BlockIndex"]: b["BlockToken"] for b in page["Blocks"]})
                token = page.get("NextToken")
                if not token:
                    return out
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _child_start(ebs, parent_id: str, description: str, attempts: int = 10) -> str:
    """Start the incremental child, backing off while the parent is not yet known as sealed."""
    for attempt in range(attempts):
        try:
            return ebs.start_snapshot(
                VolumeSize=1, ParentSnapshotId=parent_id, Description=description,
                Tags=[{"Key": "sim2real", "Value": "ebs-orphaned-child"}],
            )["SnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _parent_gone(ebs, ec2, parent_id: str, attempts: int = 10) -> tuple:
    """Wait until EC2 and the block store both no longer know the parent; the store's error."""
    for attempt in range(attempts):
        try:
            ec2.describe_snapshots(SnapshotIds=[parent_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise
            try:
                ebs.list_snapshot_blocks(SnapshotId=parent_id)
            except ClientError as gone:
                err = gone.response["Error"]
                return err["Code"], err.get("Message")
        time.sleep(min(2 ** attempt, 60))
    raise AssertionError("the deleted parent was still served after the bounded wait")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An incremental child keeps serving the exact bytes it inherited from its parent after the
    parent is deleted, beside the block it rewrote itself.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    parent = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-orphan-p-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-orphaned-parent"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _discard(ec2, sid))
    inherited = _content("inherited-2")
    _store(ebs, parent, 2, inherited)
    _store(ebs, parent, 5, _content("replaced-5"))
    ebs.complete_snapshot(SnapshotId=parent, ChangedBlocksCount=2)
    _sealed(ec2, parent)

    child = _child_start(ebs, parent, ctx.unique_name("sim2real-ebs-orphan-c-"))
    ctx.on_cleanup(lambda sid=child: _discard(ec2, sid))
    rewritten = _content("rewritten-5")
    _store(ebs, child, 5, rewritten)
    ebs.complete_snapshot(SnapshotId=child, ChangedBlocksCount=1)
    _sealed(ec2, child)

    ec2.delete_snapshot(SnapshotId=parent)
    refusal = _parent_gone(ebs, ec2, parent)
    assert refusal == ("ResourceNotFoundException", f"The snapshot '{parent}' does not exist."), (
        f"the deleted parent's listing answered {refusal!r}"
    )

    tokens = _tokens(ebs, child)
    assert sorted(tokens) == [2, 5], f"the child lists blocks {sorted(tokens)!r}, not [2, 5]"
    for index, want in ((2, inherited), (5, rewritten)):
        got = ebs.get_snapshot_block(SnapshotId=child, BlockIndex=index, BlockToken=tokens[index])
        body = got["BlockData"].read()
        assert got["DataLength"] == _SIZE, f"block {index} reported length {got['DataLength']!r}"
        assert hashlib.sha256(body).digest() == hashlib.sha256(want).digest(), (
            f"block {index} served {len(body)} bytes that differ from what was written there"
        )
        assert got["Checksum"] == _sha(want), (
            f"block {index} carried checksum {got['Checksum']!r}, not {_sha(want)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
