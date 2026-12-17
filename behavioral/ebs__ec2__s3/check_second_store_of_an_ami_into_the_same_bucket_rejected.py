"""second-store-of-an-ami-into-the-same-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-store-of-an-ami-into-the-same-bucket-rejected"
GROUP = "image-archive"
SERVICES = ["ebs", "ec2", "s3"]

_BLOCK = 512 * 1024
_TASK_WAIT_S = 1200.0
_AMI_ID = re.compile(r"ami-[0-9a-f]{8,17}")
_SNAP_ID = re.compile(r"snap-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, wanted: float, margin: float = 120.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until(probe, done, timeout_s: float, what: str, interval_s: float = 2.0):
    """Poll ``probe`` until ``done(value)`` holds; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last seen {last!r}")
        time.sleep(interval_s)


def _visible(ebs, snapshot_id: str) -> bool:
    try:
        ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _tasks(ec2, image_id: str) -> list:
    return ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]


def _settled(tasks: list) -> bool:
    return all(t["StoreTaskState"] in ("Completed", "Failed") for t in tasks)


def _keys(s3, bucket: str) -> dict:
    return {o["Key"]: o["ETag"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])}


def _make_bucket(ctx, s3, ec2, bucket: str, image_id: str) -> None:
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def drop() -> None:
        _until(lambda: _tasks(ec2, image_id), _settled, _cap(ctx, _TASK_WAIT_S, margin=30.0),
               "store tasks settled before the bucket is removed")
        for key in _keys(s3, bucket):
            s3.delete_object(Bucket=bucket, Key=key)
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drop, "NoSuchBucket"))


def _store_done(ctx, ec2, image_id: str, bucket: str) -> dict:
    def mine():
        return [t for t in _tasks(ec2, image_id) if t.get("Bucket") == bucket]

    done = _until(mine, lambda ts: bool(ts) and _settled(ts), _cap(ctx, _TASK_WAIT_S),
                  f"store into {bucket} finished")
    assert done[0]["StoreTaskState"] == "Completed", (
        f"store into the bucket ended {done[0]['StoreTaskState']!r}: "
        f"{done[0].get('StoreTaskFailureReason')!r}"
    )
    return done[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Storing an AMI into a bucket that already holds its stored object is refused with
    InvalidRequest and leaves that object as it was, while the same store into a second bucket
    completes.
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-amidup-").lower()
    tag = [{"Key": "sim2real", "Value": name}]

    block = (hashlib.sha256(name.encode()).digest() * (_BLOCK // 32))[:_BLOCK]
    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag, Description=name)["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id),
                             "InvalidSnapshot.NotFound"))
    assert _SNAP_ID.fullmatch(snap_id), f"started snapshot id {snap_id!r} is not snap-<hex>"
    ebs.put_snapshot_block(
        SnapshotId=snap_id, BlockIndex=0, BlockData=block, DataLength=len(block),
        Checksum=base64.b64encode(hashlib.sha256(block).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
           lambda s: s in ("completed", "error"), _cap(ctx, 300.0), "snapshot completed")
    _until(lambda: _visible(ebs, snap_id), bool, _cap(ctx, 120.0),
           "snapshot visible to the direct API")

    image_id = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id),
                             "InvalidAMIID.NotFound"))
    assert _AMI_ID.fullmatch(image_id), f"registered image id {image_id!r} is not ami-<hex>"
    state = _until(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
                   lambda s: s in ("available", "failed"), _cap(ctx, 300.0), "image available")
    assert state == "available", f"image ended {state!r}, expected 'available'"

    first, second = f"{name}-a", f"{name}-b"
    _make_bucket(ctx, s3, ec2, first, image_id)
    _make_bucket(ctx, s3, ec2, second, image_id)

    key = ec2.create_store_image_task(ImageId=image_id, Bucket=first)["ObjectKey"]
    assert key == f"{image_id}.bin", f"store task names object {key!r}, expected <image id>.bin"
    _store_done(ctx, ec2, image_id, first)
    before = _until(lambda: _keys(s3, first), lambda k: key in k, _cap(ctx, 60.0),
                    "stored object listed")
    assert list(before) == [key], f"first bucket holds {sorted(before)!r}, expected [{key!r}]"

    code, message = _refusal(lambda: ec2.create_store_image_task(ImageId=image_id, Bucket=first))
    assert code == "InvalidRequest", f"a repeat store into the same bucket gave {code!r}"
    assert message == (
        "The AMI already exists in the bucket. "
        "You can't create multiple copies of an AMI in the same S3 bucket."
    ), (
        f"repeat store refused with message {message!r}"
    )

    after = _keys(s3, first)
    assert after == before, f"first bucket changed after the refusal: {before!r} -> {after!r}"
    mine = [t for t in _tasks(ec2, image_id) if t.get("Bucket") == first]
    assert len(mine) == 1, f"store tasks for the first bucket after the refusal: {mine!r}"

    twin = ec2.create_store_image_task(ImageId=image_id, Bucket=second)["ObjectKey"]
    assert twin == key, f"store into the second bucket names {twin!r}, expected {key!r}"
    _store_done(ctx, ec2, image_id, second)
    copy = _until(lambda: _keys(s3, second), lambda k: twin in k, _cap(ctx, 60.0),
                  "second stored object listed")
    assert list(copy) == [twin], f"second bucket holds {sorted(copy)!r}, expected [{twin!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
