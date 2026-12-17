"""larger-child-snapshot-serves-block-past-parent-extent."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "larger-child-snapshot-serves-block-past-parent-extent"
GROUP = "data-plane"
SERVICES = ["ebs"]

_BLK = 524288
_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{1,256}")  # URL-safe base64, up to 256
_GIB_BLOCKS = (1024 ** 3) // _BLK  # block indexes one GiB of volume spans


def _content(word: str) -> bytes:
    """512 KiB made of the BLAKE2b digest of ``word``, repeated."""
    piece = hashlib.blake2b(word.encode()).digest()
    return piece * (_BLK // len(piece))


def _sum(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _store(ebs, snapshot_id: str, index: int, data: bytes) -> None:
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=index, BlockData=data, DataLength=len(data),
        Checksum=_sum(data), ChecksumAlgorithm="SHA256",
    )


def _erase(ec2, snapshot_id: str) -> None:
    """Delete the snapshot; EC2's not-found answer means nothing is left."""
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _seal(ebs, ec2, snapshot_id: str, count: int, limit_s: float = 600.0) -> None:
    """Complete the snapshot and poll EC2 until it reports ``completed``."""
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=count)
    stop = time.monotonic() + limit_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        assert state != "error", "a sealed snapshot entered the error state"
        assert time.monotonic() < stop, f"snapshot still {state!r} after {limit_s}s"
        time.sleep(2)


def _retrying(call, code: str, tries: int = 9):
    """``call()``, backing off while it answers ``code`` as the block store catches up."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == tries - 1:
                raise
        time.sleep(min(3 * 2 ** n, 30))
    raise AssertionError("unreachable")


def _all_pages(op, key: str, **kw) -> tuple:
    """Every item under ``key`` across pages, and the first page's VolumeSize."""
    items, nxt, size = [], None, None
    while True:
        page = op(**kw, **({"NextToken": nxt} if nxt else {}))
        size = page["VolumeSize"] if size is None else size
        items.extend(page[key])
        nxt = page.get("NextToken")
        if not nxt:
            return items, size


def _cap(ctx, ceiling_s: float) -> float:
    """A poll deadline no later than the check's remaining budget allows."""
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 45.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A child snapshot started larger than its parent accepts a block past the parent's last
    index, lists it beside the inherited block, and diffs it as new against the parent.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-grow-")
    tag = [{"Key": "sim2real", "Value": "ebs-grown-child"}]

    parent = ebs.start_snapshot(VolumeSize=1, Description=label + "-p", Tags=tag)["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _erase(ec2, sid))
    assert _SNAP_ID.fullmatch(parent), f"the parent id of length {len(parent)} is off the snap- form"
    base = _content(parent)
    _store(ebs, parent, 0, base)
    _seal(ebs, ec2, parent, 1, _cap(ctx, 600.0))

    child = _retrying(
        lambda: ebs.start_snapshot(
            VolumeSize=2, ParentSnapshotId=parent, Description=label + "-c", Tags=tag
        ),
        "ValidationException",
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=child: _erase(ec2, sid))
    assert _SNAP_ID.fullmatch(child), f"the child id of length {len(child)} is off the snap- form"
    assert child != parent, "the child snapshot was given its parent's id"
    beyond = _GIB_BLOCKS + 5
    extra = _content(child)
    _store(ebs, child, beyond, extra)
    _seal(ebs, ec2, child, 1, _cap(ctx, 600.0))

    blocks, size = _retrying(
        lambda: _all_pages(ebs.list_snapshot_blocks, "Blocks", SnapshotId=child),
        "ResourceNotFoundException",
    )
    tokens = {b["BlockIndex"]: b["BlockToken"] for b in blocks}
    for index, tok in tokens.items():
        assert isinstance(tok, str) and _TOKEN.fullmatch(tok), f"block {index} lists a token off the documented form"
    assert size == 2, f"the child lists a volume of {size!r} GiB, not 2"
    assert sorted(tokens) == [0, beyond], f"the child lists blocks {sorted(tokens)!r}, not [0, {beyond}]"

    for index, want in ((0, base), (beyond, extra)):
        got = ebs.get_snapshot_block(SnapshotId=child, BlockIndex=index, BlockToken=tokens[index])
        body = got["BlockData"].read()
        assert body == want, f"block {index} of the child served {len(body)} bytes unlike the write"
        assert got["Checksum"] == _sum(want), f"block {index} checksum was {got['Checksum']!r}"

    changed, diff_size = _all_pages(
        ebs.list_changed_blocks, "ChangedBlocks", FirstSnapshotId=parent, SecondSnapshotId=child
    )
    # The diff reports the first snapshot's volume size, not the larger second one's.
    assert diff_size == 1, f"the diff reports a volume of {diff_size!r} GiB, not the parent's 1"
    assert [c["BlockIndex"] for c in changed] == [beyond], (
        f"parent-to-child diff lists {[c['BlockIndex'] for c in changed]!r}, not [{beyond}]"
    )
    assert "FirstBlockToken" not in changed[0], (
        "the diff names a parent token for an index past the parent's extent"
    )
    second = changed[0]["SecondBlockToken"]
    assert isinstance(second, str) and _TOKEN.fullmatch(second), "the diff's child token is off the documented form"
    via_diff = ebs.get_snapshot_block(
        SnapshotId=child, BlockIndex=beyond, BlockToken=second
    )["BlockData"].read()
    assert via_diff == extra, f"the diff's child token served {len(via_diff)} bytes unlike the write"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
