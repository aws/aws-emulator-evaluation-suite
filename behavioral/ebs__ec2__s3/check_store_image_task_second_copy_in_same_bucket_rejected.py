"""store-image-task-second-copy-in-same-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "store-image-task-second-copy-in-same-bucket-rejected"
GROUP = "store-restore"
SERVICES = ["ebs", "ec2", "s3"]

_BLOCK = 524288  # the EBS direct API's one block size


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    return time.monotonic() + cap


def _wait_for(read, done, until: float, what: str):
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _task(ec2, image_id: str):
    rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    return rows[0] if rows else None


def _completed(row) -> bool:
    if row is not None and row["StoreTaskState"] == "Failed":
        raise AssertionError(f"store task failed: {row.get('StoreTaskFailureReason')!r}")
    return row is not None and row["StoreTaskState"] == "Completed"


def _objects(s3, bucket: str) -> dict:
    found = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents", []):
            found[o["Key"]] = o["ETag"]
    return found


def _drop_bucket(s3, bucket: str):
    def drop() -> None:
        for up in s3.list_multipart_uploads(Bucket=bucket).get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for key in _objects(s3, bucket):
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)

    return _teardown(drop, "NoSuchBucket")


def _let_store_finish(ec2, image_id: str):
    """A store task still running when teardown starts is waited out before its inputs go."""

    def settle() -> None:
        _wait_for(lambda: _task(ec2, image_id),
                  lambda r: r is None or r["StoreTaskState"] != "InProgress",
                  time.monotonic() + 600, "store task end before teardown")

    return settle


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a stored copy of an AMI is in a bucket, a second store of that AMI to the same bucket
    is refused and the object is untouched; once the copy is deleted the same store is accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-store-restore.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-amidup-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    block = os.urandom(_BLOCK)

    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag, Description=name, Timeout=60)["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"snapshot id has an unexpected form: {snap_id!r}"
    ebs.put_snapshot_block(SnapshotId=snap_id, BlockIndex=0, BlockData=block, DataLength=_BLOCK,
                           Checksum=base64.b64encode(hashlib.sha256(block).digest()).decode(),
                           ChecksumAlgorithm="SHA256")
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _wait_for(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
              lambda s: s == "completed", _deadline(ctx, 300), "snapshot completed")

    def listed() -> bool:
        try:
            return bool(ebs.list_snapshot_blocks(SnapshotId=snap_id).get("Blocks"))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise

    # The store task reads the snapshot through the EBS direct API; wait until that API serves it.
    _wait_for(listed, bool, _deadline(ctx, 120), "snapshot readable through the EBS direct API")

    image_id = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName="/dev/sda1", VirtualizationType="hvm",
        BlockDeviceMappings=[{"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"AMI id has an unexpected form: {image_id!r}"

    bucket = name.lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_drop_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    key = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
    ctx.on_cleanup(_let_store_finish(ec2, image_id))
    assert key == f"{image_id}.bin", f"first store returned key {key!r}, expected {image_id + '.bin'!r}"
    _wait_for(lambda: _task(ec2, image_id), _completed, _deadline(ctx, 900), "first store Completed")
    before = _wait_for(lambda: _objects(s3, bucket), lambda o: key in o, _deadline(ctx, 60),
                       "stored object listed")
    assert list(before) == [key], f"bucket holds {sorted(before)!r} after one store, expected [{key!r}]"

    got = _refusal(lambda: ec2.create_store_image_task(ImageId=image_id, Bucket=bucket))
    want = ("InvalidRequest",
            "The AMI already exists in the bucket. You can't create multiple copies of an AMI in "
            "the same S3 bucket.")
    assert got == want, f"second store into the same bucket answered {got!r}, expected {want!r}"

    after = _objects(s3, bucket)
    assert after == before, f"the refused store changed the bucket: {before!r} -> {after!r}"

    s3.delete_object(Bucket=bucket, Key=key)
    _wait_for(lambda: _objects(s3, bucket), lambda o: key not in o, _deadline(ctx, 60),
              "stored object gone")
    again = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
    assert again == key, f"store after the copy was deleted returned key {again!r}, expected {key!r}"
    _wait_for(lambda: _task(ec2, image_id), _completed, _deadline(ctx, 900), "second store Completed")
    final = _wait_for(lambda: _objects(s3, bucket), lambda o: key in o, _deadline(ctx, 60),
                      "re-stored object listed")
    assert list(final) == [key], f"bucket holds {sorted(final)!r} after the re-store, expected [{key!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
