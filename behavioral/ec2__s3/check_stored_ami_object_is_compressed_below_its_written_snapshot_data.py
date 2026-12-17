"""stored-ami-object-is-compressed-below-its-written-snapshot-data."""
from __future__ import annotations

import base64
import hashlib
import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stored-ami-object-is-compressed-below-its-written-snapshot-data"
GROUP = "ami-store"
SERVICES = ["ec2", "s3"]

_EBS_BLOCK = 512 * 1024
# Enough blocks that the written data exceeds the stored object of a highly compressible AMI.
_WRITTEN_BLOCKS = 22


def _swallow_missing(undo, *codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found ``codes`` as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _wait_for(read, done, *, what: str, ctx, cap_s: float):
    """Read until ``done(value)``; back off from 2 s and raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + limit
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {limit:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _patterned_block(index: int) -> bytes:
    """One EBS block of a short repeating text, so it compresses far below its size."""
    unit = f"block-{index:02d}:compressible-pattern;".encode()
    return (unit * (_EBS_BLOCK // len(unit) + 1))[:_EBS_BLOCK]


def _random_block(index: int) -> bytes:
    """One EBS block of seeded pseudo-random bytes, which no compression can shrink."""
    return random.Random(f"incompressible-{index}").randbytes(_EBS_BLOCK)


def _listed_blocks(ebs, snap_id: str) -> int:
    """How many blocks ListSnapshotBlocks reports; -1 while the snapshot is not yet listable."""
    try:
        return len(ebs.list_snapshot_blocks(SnapshotId=snap_id)["Blocks"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return -1


def _bucket_keys(s3, bucket: str) -> list[str]:
    """Every object key in ``bucket``, sorted."""
    return sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    )


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for key in _bucket_keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _snapshot_of(ctx, ec2, ebs, block, label: str, tag) -> str:
    """A completed one-GiB snapshot holding ``_WRITTEN_BLOCKS`` blocks built by ``block``."""
    snap_id = ebs.start_snapshot(VolumeSize=1, Description=label, Tags=tag)["SnapshotId"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ec2.delete_snapshot(SnapshotId=snap_id), "InvalidSnapshot.NotFound")
    )
    assert snap_id.startswith("snap-"), f"StartSnapshot returned id {snap_id!r}"
    for index in range(_WRITTEN_BLOCKS):
        data = block(index)
        ebs.put_snapshot_block(
            SnapshotId=snap_id,
            BlockIndex=index,
            BlockData=data,
            DataLength=len(data),
            Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
            ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=_WRITTEN_BLOCKS)
    return snap_id


def _image_of(ctx, ec2, snap_id: str, label: str, tag) -> str:
    """An AMI whose root device is ``snap_id``, deregistered at cleanup."""
    image_id = ec2.register_image(
        Name=label,
        Description=label,
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(
        _swallow_missing(
            lambda: ec2.deregister_image(ImageId=image_id),
            "InvalidAMIID.NotFound",
            "InvalidAMIID.Unavailable",
        )
    )
    assert image_id.startswith("ami-"), f"RegisterImage returned id {image_id!r}"
    return image_id


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Storing AMIs in S3 compresses snapshot data: of two AMIs with equal written data, the patterned
    one's `<ami-id>.bin` object is smaller than that data and than the random one's, which is not,
    and each AMI lands as one object carrying its name, description and owner as metadata.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/store-restore-how-it-works.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-amistore-")
    tag = [{"Key": "sim2real", "Value": name}]

    bucket = name.lower()
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_swallow_missing(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))

    labels = {"patterned": f"{name}-patterned", "random": f"{name}-random"}
    snaps = {
        "patterned": _snapshot_of(ctx, ec2, ebs, _patterned_block, labels["patterned"], tag),
        "random": _snapshot_of(ctx, ec2, ebs, _random_block, labels["random"], tag),
    }
    _wait_for(
        lambda: sorted(s["State"] for s in ec2.describe_snapshots(SnapshotIds=list(snaps.values()))["Snapshots"]),
        lambda states: states == ["completed", "completed"],
        what="both snapshots completed",
        ctx=ctx,
        cap_s=300,
    )
    # The store task reads the blocks through the EBS direct API, which can trail the EC2 state.
    for kind, snap_id in snaps.items():
        _wait_for(
            lambda snap_id=snap_id: _listed_blocks(ebs, snap_id),
            lambda n: n == _WRITTEN_BLOCKS,
            what=f"all written blocks of the {kind} snapshot listed",
            ctx=ctx,
            cap_s=120,
        )

    images = {kind: _image_of(ctx, ec2, snaps[kind], labels[kind], tag) for kind in snaps}
    keys = {}
    for kind, image_id in images.items():
        keys[kind] = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
        assert keys[kind] == f"{image_id}.bin", (
            f"store task for the {kind} AMI named object {keys[kind]!r}, expected {image_id}.bin"
        )

    results = _wait_for(
        lambda: ec2.describe_store_image_tasks(ImageIds=list(images.values()))["StoreImageTaskResults"],
        lambda r: len(r) == 2 and all(t.get("StoreTaskState") in ("Completed", "Failed") for t in r),
        what="both store tasks in a terminal state",
        ctx=ctx,
        cap_s=1200,
    )
    by_image = {t["AmiId"]: t for t in results}
    for kind, image_id in images.items():
        task = by_image[image_id]
        assert task["StoreTaskState"] == "Completed", (
            f"{kind} store task ended {task['StoreTaskState']!r}: {task.get('StoreTaskFailureReason')!r}"
        )
        placed = (task["Bucket"], task["S3objectKey"])
        assert placed == (bucket, keys[kind]), (
            f"{kind} store task reports destination {placed!r}, expected {(bucket, keys[kind])!r}"
        )

    listed = _bucket_keys(s3, bucket)
    assert listed == sorted(keys.values()), f"bucket holds keys {listed!r}, expected one object per AMI"

    written = _WRITTEN_BLOCKS * _EBS_BLOCK
    sizes = {}
    for kind, key in keys.items():
        head = s3.head_object(Bucket=bucket, Key=key)
        sizes[kind] = head["ContentLength"]
        meta = head.get("Metadata", {})
        carried = {k: meta.get(k) for k in ("ami-name", "ami-description", "ami-owner-account")}
        expected = {"ami-name": labels[kind], "ami-description": labels[kind], "ami-owner-account": ctx.account}
        assert carried == expected, f"{kind} object metadata carries {carried!r}, expected {expected!r}"
    assert sizes["random"] >= written, (
        f"random-data object is {sizes['random']} bytes, below the {written} bytes written to its snapshot"
    )
    assert 0 < sizes["patterned"] < written, (
        f"patterned-data object is {sizes['patterned']} bytes; its snapshot held {written} bytes "
        "of repeating data, which compression stores in fewer bytes"
    )
    assert sizes["patterned"] < sizes["random"], (
        f"patterned-data object ({sizes['patterned']} bytes) is not smaller than the random-data "
        f"object ({sizes['random']} bytes) though both snapshots held {written} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
