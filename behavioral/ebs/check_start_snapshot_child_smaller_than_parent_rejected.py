"""start-snapshot-child-smaller-than-parent-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-child-smaller-than-parent-rejected"
GROUP = "data-plane"
SERVICES = ["ebs"]

_LEN = 524288
_PARENT_GIB = 2
_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")


def _fill(word: str) -> bytes:
    """A 512 KiB block of the SHA-384 digest of ``word``, repeated and cut to length."""
    d = hashlib.sha384(word.encode()).digest()
    return (d * (_LEN // len(d) + 1))[:_LEN]


def _drop(ec2, snapshot_id: str) -> None:
    """Delete the snapshot; EC2's not-found answer means it is already gone."""
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _wait_completed(ec2, snapshot_id: str, limit_s: float = 600.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"]
        if state == "completed":
            return
        assert state != "error", "the parent snapshot entered the error state"
        assert time.monotonic() < stop, f"the parent was still {state!r} after {limit_s}s"
        time.sleep(2)


def _start_child(ebs, parent: str, size: int, label: str, tries: int = 9) -> dict:
    """Start a child of ``parent``, backing off while the block store has not sealed the parent."""
    for n in range(tries):
        try:
            return ebs.start_snapshot(
                VolumeSize=size, ParentSnapshotId=parent, Description=label,
                Tags=[{"Key": "sim2real", "Value": "ebs-child-size"}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or n == tries - 1:
                raise
        time.sleep(min(3 * 2 ** n, 30))
    raise AssertionError("the parent never became usable as a parent")


def _described_with(ec2, label: str) -> list:
    """Ids of this account's snapshots whose description is exactly ``label``."""
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "description", "Values": [label]}]
    )
    return [s["SnapshotId"] for page in pages for s in page["Snapshots"]]


def _visible(ec2, label: str, limit_s: float = 120.0) -> list:
    """Poll until a snapshot described as ``label`` is listed; the ids then listed."""
    stop = time.monotonic() + limit_s
    while True:
        ids = _described_with(ec2, label)
        if ids:
            return ids
        assert time.monotonic() < stop, f"no snapshot described as the accepted child in {limit_s}s"
        time.sleep(2)


def _cap(ctx, ceiling_s: float) -> float:
    """A poll deadline no later than the check's remaining budget allows."""
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 45.0))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An incremental snapshot cannot be started with a volume smaller than its parent's,
    while a child of the parent's own size is started from the same parent.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ebs-child-size-")

    parent = ebs.start_snapshot(
        VolumeSize=_PARENT_GIB, Description=label + "-parent",
        Tags=[{"Key": "sim2real", "Value": "ebs-child-size"}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _drop(ec2, sid))
    assert _SNAP_ID.fullmatch(parent), f"the parent id of length {len(parent)} is off the snap- form"
    block = _fill(parent)
    ebs.put_snapshot_block(
        SnapshotId=parent, BlockIndex=0, BlockData=block, DataLength=len(block),
        Checksum=base64.b64encode(hashlib.sha256(block).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=parent, ChangedBlocksCount=1)
    _wait_completed(ec2, parent, _cap(ctx, 600.0))

    same = _start_child(ebs, parent, _PARENT_GIB, label + "-same")
    ctx.on_cleanup(lambda sid=same["SnapshotId"]: _drop(ec2, sid))
    assert _SNAP_ID.fullmatch(same["SnapshotId"]), "the same-size child id is off the snap- form"
    assert same["SnapshotId"] != parent, "the same-size child was given its parent's id"
    assert same["ParentSnapshotId"] == parent, (
        f"the same-size child names parent {same.get('ParentSnapshotId')!r}"
    )
    assert same["VolumeSize"] == _PARENT_GIB, f"the same-size child has size {same['VolumeSize']!r}"

    smaller_label = label + "-smaller"
    try:
        made = ebs.start_snapshot(
            VolumeSize=_PARENT_GIB - 1, ParentSnapshotId=parent, Description=smaller_label,
            Tags=[{"Key": "sim2real", "Value": "ebs-child-size"}],
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"), exc.response.get("Reason"))
    else:
        ctx.on_cleanup(lambda sid=made["SnapshotId"]: _drop(ec2, sid))
        raise AssertionError(f"a child smaller than its parent was started: {made['Status']!r}")
    assert got == (
        "ValidationException",
        f"Volume size {_PARENT_GIB - 1} is smaller than parent snapshot volume",
        "INVALID_VOLUME_SIZE",
    ), f"starting a {_PARENT_GIB - 1} GiB child of a {_PARENT_GIB} GiB parent answered {got!r}"

    kept = _visible(ec2, label + "-same", _cap(ctx, 120.0))
    assert kept == [same["SnapshotId"]], f"the accepted child is described {len(kept)} time(s)"
    listed = _described_with(ec2, smaller_label)
    assert listed == [], f"the refused child exists anyway as {len(listed)} snapshot(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
