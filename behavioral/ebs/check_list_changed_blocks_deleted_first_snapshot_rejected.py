"""list-changed-blocks-deleted-first-snapshot-rejected."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-deleted-first-snapshot-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLOCK = 512 * 1024


def _block_bytes(label: str) -> bytes:
    """512 KiB of bytes repeated from the SHA-256 of ``label``."""
    digest = hashlib.sha256(label.encode()).digest()
    return digest * (_BLOCK // len(digest))


def _put(ebs, snapshot_id: str, index: int, label: str) -> None:
    data = _block_bytes(label)
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id,
        BlockIndex=index,
        BlockData=data,
        DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )


def _remove(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _until_completed(ec2, snapshot_id: str, budget_s: float = 300.0) -> None:
    """Poll EC2 until the sealed snapshot reports ``completed``; ``error`` fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        if state == "error":
            raise AssertionError("a sealed snapshot entered the error state")
        if time.monotonic() > deadline:
            raise AssertionError(f"a sealed snapshot was still {state!r} after {budget_s}s")
        time.sleep(2)


def _until_undescribed(ec2, snapshot_id: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_snapshots(SnapshotIds=[snapshot_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted snapshot was still described after {budget_s}s")
        time.sleep(2)


def _start_child(ebs, parent_id: str, description: str, attempts: int = 10) -> str:
    """StartSnapshot on a parent the block store may not yet know is sealed; backs off on that."""
    for attempt in range(attempts):
        try:
            return ebs.start_snapshot(
                VolumeSize=1,
                ParentSnapshotId=parent_id,
                Description=description,
                Tags=[{"Key": "sim2real", "Value": "ebs-diff-gone-parent-child"}],
            )["SnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _indices(call, key: str, **params) -> list:
    """Every BlockIndex a block listing returns, following NextToken to the last page."""
    found, token = [], None
    while True:
        page = call(**params, **({"NextToken": token} if token else {}))
        found.extend(b["BlockIndex"] for b in page[key])
        token = page.get("NextToken")
        if not token:
            return found


def _diff_indices(ebs, first: str, second: str, attempts: int = 10) -> set:
    """Changed block indices once the block store serves both sealed snapshots."""
    for attempt in range(attempts):
        try:
            return set(_indices(ebs.list_changed_blocks, "ChangedBlocks",
                                FirstSnapshotId=first, SecondSnapshotId=second))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _child_indices(ebs, snapshot_id: str, attempts: int = 10) -> set:
    """Block indices the child lists, backing off while the block store briefly answers not found."""
    for attempt in range(attempts):
        try:
            return set(_indices(ebs.list_snapshot_blocks, "Blocks", SnapshotId=snapshot_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _diff_refusal(ebs, first: str, second: str, attempts: int = 10) -> tuple:
    """(code, message, reason) the diff answers once its deleted operand is refused."""
    answered = []
    for attempt in range(attempts):
        try:
            resp = ebs.list_changed_blocks(FirstSnapshotId=first, SecondSnapshotId=second)
            answered.append(sorted(b["BlockIndex"] for b in resp["ChangedBlocks"]))
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message"), exc.response.get("Reason")
        time.sleep(min(2 ** attempt, 60))
    raise AssertionError(f"the diff against the deleted snapshot kept answering: {answered!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A diff whose first operand was deleted is refused as not found, naming that operand, after
    the same diff reported the child's rewritten block; the child still lists its inherited block.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    parent = ebs.start_snapshot(
        VolumeSize=1,
        Description=ctx.unique_name("sim2real-ebs-diffgone-p-"),
        Tags=[{"Key": "sim2real", "Value": "ebs-diff-gone-parent"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _remove(ec2, sid))
    _put(ebs, parent, 0, "parent-0")
    _put(ebs, parent, 3, "parent-3")
    ebs.complete_snapshot(SnapshotId=parent, ChangedBlocksCount=2)
    _until_completed(ec2, parent)

    child = _start_child(ebs, parent, ctx.unique_name("sim2real-ebs-diffgone-c-"))
    ctx.on_cleanup(lambda sid=child: _remove(ec2, sid))
    _put(ebs, child, 3, "child-3")
    ebs.complete_snapshot(SnapshotId=child, ChangedBlocksCount=1)
    _until_completed(ec2, child)

    changed = _diff_indices(ebs, parent, child)
    assert changed == {3}, f"the diff of the live pair reported blocks {sorted(changed)!r}, not [3]"

    ec2.delete_snapshot(SnapshotId=parent)
    _until_undescribed(ec2, parent)

    got = _diff_refusal(ebs, parent, child)
    assert got == (
        "ResourceNotFoundException",
        f"The snapshot '{parent}' does not exist.",
        "SNAPSHOT_NOT_FOUND",
    ), f"the diff from the deleted first snapshot was refused with {got!r}"

    # The child keeps serving the block it inherited from the deleted parent.
    kept = _child_indices(ebs, child)
    assert kept == {0, 3}, f"the surviving child lists blocks {sorted(kept)!r}, not [0, 3]"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
