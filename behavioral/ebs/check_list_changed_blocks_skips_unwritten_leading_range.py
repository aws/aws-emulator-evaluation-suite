"""list-changed-blocks-skips-unwritten-leading-range."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-skips-unwritten-leading-range"
GROUP = "changed-block-paging"
SERVICES = ["ebs"]

_BLOCK = 524288  # the EBS direct API block size in bytes
_PARENT_INDEXES = (2000, 2001, 2002)
_REWRITTEN = 2000
_PAGE_CAP = 40
_SNAPSHOT_ID = re.compile(r"snap-[0-9a-f]{8,17}")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{1,256}")


def _token(entry: dict, key: str) -> str:
    """The block token ``key`` of a listed entry, held to the modelled 256-character bound."""
    token = entry.get(key)
    assert isinstance(token, str) and _TOKEN.fullmatch(token), (
        f"{key} is not a 1-256 character base64 token: {token!r}"
    )
    return token


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _write(ebs, snapshot_id: str, index: int, data: bytes) -> None:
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


def _start_child(ebs, parent_id: str, tag: list, description: str) -> str:
    """StartSnapshot on the parent, retried while the direct API still calls the parent incomplete."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ebs.start_snapshot(
                VolumeSize=2, ParentSnapshotId=parent_id, Tags=tag, Description=description,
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


def _changed_page(ctx, ebs, **kwargs) -> dict:
    """One ListChangedBlocks page, polled while the just-sealed snapshot is not yet served."""
    end = _deadline(ctx, 180.0)
    while True:
        try:
            return ebs.list_changed_blocks(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > end:
                raise
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With nothing written below index 2000, ListChangedBlocks from index 0 with MaxResults 100
    skips that range: its first page already holds block 2000 and no page comes back empty.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": "ebs-changed-blocks-skip"}]

    parent_id = ebs.start_snapshot(
        VolumeSize=2, Tags=tag, Description=ctx.unique_name("sim2real-ebs-skip-base-"),
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent_id: _remove_snapshot(ec2, sid))
    assert _SNAPSHOT_ID.fullmatch(parent_id), f"StartSnapshot returned SnapshotId {parent_id!r}"
    originals = {i: bytes([i % 251 + 1]) * _BLOCK for i in _PARENT_INDEXES}
    for index, data in originals.items():
        _write(ebs, parent_id, index, data)
    ebs.complete_snapshot(SnapshotId=parent_id, ChangedBlocksCount=len(originals))
    _await_completed(ctx, ec2, parent_id)

    child_id = _start_child(ebs, parent_id, tag, ctx.unique_name("sim2real-ebs-skip-next-"))
    ctx.on_cleanup(lambda sid=child_id: _remove_snapshot(ec2, sid))
    assert _SNAPSHOT_ID.fullmatch(child_id), f"StartSnapshot returned SnapshotId {child_id!r}"
    assert child_id != parent_id, "the incremental snapshot reused its parent's SnapshotId"
    rewritten = bytes(range(256)) * (_BLOCK // 256)
    _write(ebs, child_id, _REWRITTEN, rewritten)
    ebs.complete_snapshot(SnapshotId=child_id, ChangedBlocksCount=1)
    _await_completed(ctx, ec2, child_id)

    pages: list[list[dict]] = []
    page_token = None
    while True:
        request = {"FirstSnapshotId": parent_id, "SecondSnapshotId": child_id,
                   "StartingBlockIndex": 0, "MaxResults": 100}
        if page_token:
            request["NextToken"] = page_token
        page = _changed_page(ctx, ebs, **request)
        pages.append(page["ChangedBlocks"])
        page_token = page.get("NextToken")
        if not page_token:
            break
        assert len(pages) < _PAGE_CAP, f"ListChangedBlocks still paging after {len(pages)} pages"

    first = [b["BlockIndex"] for b in pages[0]]
    assert first[:1] == [_REWRITTEN], (
        f"the first page from index 0 listed {first!r}; expected it to start at block "
        f"{_REWRITTEN}, skipping the unwritten indexes below it"
    )
    empty = [n for n, blocks in enumerate(pages) if not blocks]
    assert empty == [], f"pages {empty!r} of {len(pages)} came back with no ChangedBlocks"
    listed = [b["BlockIndex"] for blocks in pages for b in blocks]
    assert listed == [_REWRITTEN], (
        f"changed blocks across all pages were {listed!r}; only block {_REWRITTEN} was rewritten"
    )

    entry = pages[0][0]
    first_token = _token(entry, "FirstBlockToken")
    second_token = _token(entry, "SecondBlockToken")
    assert first_token != second_token, "the rewritten block listed one token for both snapshots"
    old = ebs.get_snapshot_block(
        SnapshotId=parent_id, BlockIndex=_REWRITTEN, BlockToken=first_token,
    )["BlockData"].read()
    assert old == originals[_REWRITTEN], (
        f"FirstBlockToken read {len(old)} bytes that differ from the parent's block {_REWRITTEN}"
    )
    new = ebs.get_snapshot_block(
        SnapshotId=child_id, BlockIndex=_REWRITTEN, BlockToken=second_token,
    )["BlockData"].read()
    assert new == rewritten, (
        f"SecondBlockToken read {len(new)} bytes that differ from the rewritten block {_REWRITTEN}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
