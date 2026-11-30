"""list-changed-blocks-unissued-page-token-rejected."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-unissued-page-token-rejected"
GROUP = "pagination"
SERVICES = ["ebs"]

_GIB = 1
_BLOCK = 512 * 1024
_PARENT_WRITES = (0, 120, 900)
# Written out of index order on purpose: the listing must come back ascending regardless.
_CHILD_WRITES = (900, 450, 0)
_CHANGED = [0, 450, 900]
_PAGE_CAP = 30


def _payload(tag: str, index: int) -> bytes:
    seed = f"{tag}:{index}:".encode()
    return (seed * (_BLOCK // len(seed) + 1))[:_BLOCK]


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_completed(ctx, ec2, sid: str) -> None:
    """Poll EC2 until the snapshot is completed; an error state fails at once."""
    timeout_s = _budget_s(ctx, 600, 60)
    stop = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < stop:
        state = ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]["State"]
        assert state != "error", f"snapshot {sid} reached state 'error' after completion"
        if state == "completed":
            return
        time.sleep(2)
    if timeout_s < 600:
        raise TimeoutError(
            f"snapshot {sid} still {state!r}: the run budget ended first; not graded"
        )
    raise AssertionError(f"snapshot {sid} still {state!r} when its wait ran out")


def _start_child(ctx, ebs, parent: str, name: str) -> str:
    """StartSnapshot on a just-completed parent, retried while the parent reads as not complete."""
    timeout_s = _budget_s(ctx, 300, 60)
    stop = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < stop:
        try:
            return ebs.start_snapshot(
                VolumeSize=_GIB,
                ParentSnapshotId=parent,
                Description=name,
                Tags=[{"Key": "sim2real", "Value": name}],
            )["SnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            last = exc.response["Error"].get("Message")
        time.sleep(2)
    if timeout_s < 300:
        raise TimeoutError(
            f"StartSnapshot kept refusing the completed parent: {last!r}"
            ": the run budget ended first; not graded"
        )
    raise AssertionError(f"StartSnapshot kept refusing the completed parent: {last!r}")


def _changed(ctx, ebs, first: str, second: str, **kw) -> list[list[dict]]:
    """Every page of ListChangedBlocks, retried on not-found while the read plane catches up."""
    timeout_s = _budget_s(ctx, 300, 60)
    stop = time.monotonic() + timeout_s
    while True:
        pages: list[list[dict]] = []
        token = None
        try:
            for _ in range(_PAGE_CAP):
                args = dict(FirstSnapshotId=first, SecondSnapshotId=second, **kw)
                if token:
                    args["NextToken"] = token
                page = ebs.list_changed_blocks(**args)
                assert page["BlockSize"] == _BLOCK, f"BlockSize was {page['BlockSize']!r}"
                assert page["VolumeSize"] == _GIB, f"VolumeSize was {page['VolumeSize']!r}"
                pages.append(page["ChangedBlocks"])
                token = page.get("NextToken")
                if not token:
                    return pages
            raise AssertionError(f"ListChangedBlocks still issued a NextToken after {_PAGE_CAP} pages")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > stop:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException" and timeout_s < 300:
                    raise TimeoutError(
                        "ListChangedBlocks still not found: the run budget ended first; not graded"
                    ) from exc
                raise
        time.sleep(2)


def _indexes(pages: list[list[dict]]) -> list[int]:
    return [b["BlockIndex"] for page in pages for b in page]


def _snapshot_teardown(ebs, ec2, sid: str, written: int):
    """Complete the snapshot if still pending, wait out pending, then delete it."""

    def undo() -> None:
        try:
            state = ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if state == "pending":
            ebs.complete_snapshot(SnapshotId=sid, ChangedBlocksCount=written)
            # Two snapshots share the suite's cleanup budget.
            stop = time.monotonic() + 25
            while time.monotonic() < stop:
                state = ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]["State"]
                if state != "pending":
                    break
                time.sleep(2)
        try:
            ec2.delete_snapshot(SnapshotId=sid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise

    return undo


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ListChangedBlocks lists ascending by block index whatever the write order, windows on
    StartingBlockIndex, serves the block just written, and refuses a page token it never
    issued; whether an issued token is honoured is not asserted.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_ListChangedBlocks.html
    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ebs-lcbtok-")

    parent = ebs.start_snapshot(
        VolumeSize=_GIB, Description=name, Tags=[{"Key": "sim2real", "Value": name}]
    )["SnapshotId"]
    ctx.on_cleanup(_snapshot_teardown(ebs, ec2, parent, len(_PARENT_WRITES)))
    for idx in _PARENT_WRITES:
        data = _payload("parent", idx)
        ebs.put_snapshot_block(
            SnapshotId=parent, BlockIndex=idx, BlockData=data, DataLength=_BLOCK,
            Checksum=_b64_sha256(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=parent, ChangedBlocksCount=len(_PARENT_WRITES))
    _await_completed(ctx, ec2, parent)

    child = _start_child(ctx, ebs, parent, name)
    ctx.on_cleanup(_snapshot_teardown(ebs, ec2, child, len(_CHILD_WRITES)))
    for idx in _CHILD_WRITES:
        data = _payload("child", idx)
        ebs.put_snapshot_block(
            SnapshotId=child, BlockIndex=idx, BlockData=data, DataLength=_BLOCK,
            Checksum=_b64_sha256(data), ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=child, ChangedBlocksCount=len(_CHILD_WRITES))
    _await_completed(ctx, ec2, child)

    # Smallest page size the API accepts; three changed blocks fit in one page.
    paged = _changed(ctx, ebs, parent, child, MaxResults=100)
    walked = _indexes(paged)
    assert walked == _CHANGED, (
        f"the paged walk listed indexes {walked!r} across {len(paged)} page(s), "
        f"expected {_CHANGED!r} ascending though written as {list(_CHILD_WRITES)!r}"
    )
    by_index = {b["BlockIndex"]: b for page in paged for b in page}
    got = ebs.get_snapshot_block(
        SnapshotId=child, BlockIndex=450, BlockToken=by_index[450]["SecondBlockToken"]
    )
    body = got["BlockData"].read()
    assert body == _payload("child", 450), (
        f"block 450 read back {len(body)} bytes not equal to the {_BLOCK} bytes written to it"
    )

    after_gap = _indexes(_changed(ctx, ebs, parent, child, StartingBlockIndex=451))
    assert after_gap == [900], (
        f"StartingBlockIndex=451 listed {after_gap!r}, expected [900], the next changed index"
    )
    at_index = _indexes(_changed(ctx, ebs, parent, child, StartingBlockIndex=450))
    assert at_index == [450, 900], f"StartingBlockIndex=450 listed {at_index!r}, expected [450, 900]"

    forged = base64.b64encode(b"sim2real-page-token-never-issued").decode()
    code, msg = _refusal(
        lambda: ebs.list_changed_blocks(
            FirstSnapshotId=parent, SecondSnapshotId=child, MaxResults=100, NextToken=forged
        )
    )
    assert (code, msg) == ("ValidationException", f"The pagination token {forged} is invalid."), (
        f"an unissued NextToken was refused with {code!r}: {msg!r}"
    )

    again = _indexes(_changed(ctx, ebs, parent, child, MaxResults=100))
    assert again == _CHANGED, f"after the refusal the paged walk listed {again!r}, expected {_CHANGED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
