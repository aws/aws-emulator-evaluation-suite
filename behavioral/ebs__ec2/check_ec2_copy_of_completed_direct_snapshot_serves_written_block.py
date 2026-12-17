"""ec2-copy-of-completed-direct-snapshot-serves-written-block."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-copy-of-completed-direct-snapshot-serves-written-block"
GROUP = "snapshot-lifecycle"
SERVICES = ["ebs", "ec2"]

CHUNK = 524288
WRITTEN_INDEX = 3
SNAP_FORM = r"snap-[0-9a-f]{17}"


def _wait(read, ready, what: str, cap_s: float):
    """Poll ``read`` every 2 s until ``ready``; raise with the last answer once ``cap_s`` passes."""
    end = time.monotonic() + cap_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {seen!r} after {cap_s:.0f}s")
        time.sleep(2)


def _state(ec2, snap: str):
    """EC2's state for ``snap``; None when it is unknown to EC2."""
    try:
        rows = ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return None
        raise
    return rows[0]["State"] if rows else None


def _discard(ec2, snap: str, seal=None) -> None:
    """Seal an open snapshot through ``seal``, let it leave pending, then delete it."""
    if seal is not None and _state(ec2, snap) == "pending":
        seal()
    if _wait(lambda: _state(ec2, snap), lambda s: s != "pending", f"{snap} settling", 900.0) is None:
        return
    try:
        ec2.delete_snapshot(SnapshotId=snap)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _direct_blocks(ebs, snap: str):
    """Every (index, token) the direct APIs list for ``snap``, following NextToken."""
    blocks, token = [], None
    while True:
        page = ebs.list_snapshot_blocks(SnapshotId=snap, **({"NextToken": token} if token else {}))
        blocks += [(b["BlockIndex"], b["BlockToken"]) for b in page["Blocks"]]
        token = page.get("NextToken")
        if not token:
            return blocks, page["VolumeSize"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An EC2 copy of a snapshot written and completed through the EBS direct APIs lists the
    source's one written block and serves its bytes unchanged through the direct APIs.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-directcopy-")
    tagset = [{"Key": "sim2real", "Value": name}]

    begun = ebs.start_snapshot(VolumeSize=1, Description=name, Tags=tagset, ClientToken=name)
    source = begun["SnapshotId"]
    ctx.on_cleanup(lambda s=source: _discard(
        ec2, s, lambda: ebs.complete_snapshot(SnapshotId=s, ChangedBlocksCount=1)))
    assert re.fullmatch(SNAP_FORM, source), f"StartSnapshot returned SnapshotId {source!r}"

    data = hashlib.sha256(name.encode()).digest() * (CHUNK // 32)
    ebs.put_snapshot_block(
        SnapshotId=source, BlockIndex=WRITTEN_INDEX, BlockData=data, DataLength=CHUNK,
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )

    ebs.complete_snapshot(SnapshotId=source, ChangedBlocksCount=1)
    settled = _wait(lambda: _state(ec2, source), lambda s: s != "pending", "source sealing", 900.0)
    assert settled == "completed", f"the source snapshot settled as {settled!r}"

    copy = ec2.copy_snapshot(
        SourceSnapshotId=source, SourceRegion=ctx.region, Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tagset}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda c=copy: _discard(ec2, c))
    assert re.fullmatch(SNAP_FORM, copy) and copy != source, (
        f"CopySnapshot of the completed source returned SnapshotId {copy!r}"
    )

    finished = _wait(lambda: _state(ec2, copy), lambda s: s != "pending", "copy completion", 1200.0)
    assert finished == "completed", f"the copy settled as {finished!r}"

    listed, size = _direct_blocks(ebs, copy)
    assert ([i for i, _ in listed], size) == ([WRITTEN_INDEX], 1), (
        f"the copy lists block indexes {[i for i, _ in listed]!r} of a {size!r} GiB volume; "
        f"expected [{WRITTEN_INDEX}] of 1 GiB"
    )
    body = ebs.get_snapshot_block(
        SnapshotId=copy, BlockIndex=WRITTEN_INDEX, BlockToken=listed[0][1])["BlockData"].read()
    assert body == data, (
        f"the copy served {len(body)} bytes with sha256 {hashlib.sha256(body).hexdigest()}; "
        f"expected the {CHUNK} bytes written, sha256 {hashlib.sha256(data).hexdigest()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
