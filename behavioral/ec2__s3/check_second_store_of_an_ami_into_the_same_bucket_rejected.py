"""second-store-of-an-ami-into-the-same-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-store-of-an-ami-into-the-same-bucket-rejected"
GROUP = "ami-store"
SERVICES = ["ec2", "s3"]

_BLOCK_BYTES = 512 * 1024


def _ignore_gone(undo, *codes: str):
    """Cleanup wrapper: ``undo`` may answer only the resource's own not-found ``codes``."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` gets; raises when the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _until(read, ok, *, ctx, label: str, cap_s: float):
    """Poll ``read`` until ``ok``; starts at 2 s between reads and backs off to 15 s."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    stop = time.monotonic() + budget
    gap = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last saw {seen!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _block_count(ebs, snapshot_id: str) -> int:
    try:
        return len(ebs.list_snapshot_blocks(SnapshotId=snapshot_id)["Blocks"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return -1


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> list[str]:
    return sorted(
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    )


def _store_finished(ec2, image_id: str, *, ctx) -> dict:
    return _until(
        lambda: ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"],
        lambda r: bool(r) and r[0].get("StoreTaskState") in ("Completed", "Failed"),
        ctx=ctx,
        label="store task terminal state",
        cap_s=1200,
    )[0]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A stored AMI's object is visible in the bucket once its store task completes, and a second
    store of that AMI into the same bucket is refused while the object is there.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-store-restore.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-amidup-")
    tagset = [{"Key": "sim2real", "Value": name}]

    bucket = name.lower()
    req = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_ignore_gone(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    snapshot_id = ebs.start_snapshot(VolumeSize=1, Description=name, Tags=tagset)["SnapshotId"]
    ctx.on_cleanup(
        _ignore_gone(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id), "InvalidSnapshot.NotFound")
    )
    assert snapshot_id.startswith("snap-"), f"StartSnapshot gave {snapshot_id!r}"
    payload = (name.encode() * (_BLOCK_BYTES // len(name) + 1))[:_BLOCK_BYTES]
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id,
        BlockIndex=0,
        BlockData=payload,
        DataLength=len(payload),
        Checksum=base64.b64encode(hashlib.sha256(payload).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=1)
    _until(
        lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        ctx=ctx,
        label="snapshot completed",
        cap_s=300,
    )
    # The store task reads blocks through the EBS direct API, which can trail the EC2 state.
    _until(lambda: _block_count(ebs, snapshot_id), lambda n: n == 1, ctx=ctx,
           label="written block listed", cap_s=120)

    image_id = ec2.register_image(
        Name=name,
        Architecture="x86_64",
        VirtualizationType="hvm",
        EnaSupport=True,
        RootDeviceName="/dev/xvda",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snapshot_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tagset}],
    )["ImageId"]
    ctx.on_cleanup(
        _ignore_gone(
            lambda: ec2.deregister_image(ImageId=image_id),
            "InvalidAMIID.NotFound",
            "InvalidAMIID.Unavailable",
        )
    )
    assert image_id.startswith("ami-"), f"RegisterImage gave {image_id!r}"

    key = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
    assert key == f"{image_id}.bin", f"ObjectKey was {key!r}, expected {image_id}.bin"
    first = _store_finished(ec2, image_id, ctx=ctx)
    assert first["StoreTaskState"] == "Completed", (
        f"store task ended {first['StoreTaskState']!r}: {first.get('StoreTaskFailureReason')!r}"
    )
    listed = _keys(s3, bucket)
    assert listed == [key], f"bucket lists {listed!r} after the store task completed, expected [{key!r}]"
    etag = s3.head_object(Bucket=bucket, Key=key)["ETag"]

    got = _refusal(lambda: ec2.create_store_image_task(ImageId=image_id, Bucket=bucket))
    assert got == (
        "InvalidRequest",
        "The AMI already exists in the bucket. You can't create multiple copies of an AMI in the same S3 bucket.",
    ), f"a repeated store into the same bucket answered {got!r}"

    still = _keys(s3, bucket)
    assert still == [key], f"after the refused store the bucket lists {still!r}, expected [{key!r}]"
    kept = s3.head_object(Bucket=bucket, Key=key)["ETag"]
    assert kept == etag, f"the refused store changed the object: ETag {etag!r} became {kept!r}"
    tasks = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    starts = [t["TaskStartTime"] for t in tasks]
    assert starts == [first["TaskStartTime"]], (
        f"the refused store left task start times {starts!r}, expected only the first task's"
    )

    # With the stored object removed, the identical request is accepted and stores the AMI again.
    s3.delete_object(Bucket=bucket, Key=key)
    _until(lambda: _keys(s3, bucket), lambda k: k == [], ctx=ctx, label="object deleted", cap_s=60)
    again = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
    assert again == key, f"the repeated store named object {again!r}, expected {key!r}"
    second = _until(
        lambda: ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"],
        lambda r: bool(r)
        and r[0]["TaskStartTime"] != first["TaskStartTime"]
        and r[0].get("StoreTaskState") in ("Completed", "Failed"),
        ctx=ctx,
        label="repeated store task terminal state",
        cap_s=1200,
    )[0]
    assert second["StoreTaskState"] == "Completed", (
        f"repeated store ended {second['StoreTaskState']!r}: {second.get('StoreTaskFailureReason')!r}"
    )
    relisted = _keys(s3, bucket)
    assert relisted == [key], f"bucket lists {relisted!r} after the repeated store, expected [{key!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
