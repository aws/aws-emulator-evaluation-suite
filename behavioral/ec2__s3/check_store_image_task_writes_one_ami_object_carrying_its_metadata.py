"""store-image-task-writes-one-ami-object-carrying-its-metadata."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "store-image-task-writes-one-ami-object-carrying-its-metadata"
GROUP = "ami-store"
SERVICES = ["ec2", "s3"]

_BLOCK = 524288  # the EBS direct API writes whole 512 KiB blocks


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


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Abort unfinished uploads, delete every object, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    args = {"Bucket": bucket}
    # us-east-1 is S3's default location and refuses an explicit LocationConstraint naming it.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _store_settled(ec2, image_id: str) -> bool:
    rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    return all(r["StoreTaskState"] != "InProgress" for r in rows)


def _retire_image(ctx, ec2, image_id: str) -> None:
    """Deregister the AMI once no store task still reads its snapshot."""
    _until(lambda: _store_settled(ec2, image_id), bool, "store tasks settled", _cap(ctx, 600.0), 5.0)
    ec2.deregister_image(ImageId=image_id)


def _blocks_listed(ebs, snap_id: str) -> bool:
    """The EBS direct API lists a newly completed snapshot's blocks a little after EC2 does."""
    try:
        return len(ebs.list_snapshot_blocks(SnapshotId=snap_id)["Blocks"]) == 1
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return False


def _ami_with_data(ctx, ec2, ebs, name: str, description: str) -> str:
    """An HVM AMI over a 1 GiB snapshot holding one written block."""
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag_list, Description=f"sim2real {name}")["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"StartSnapshot returned {snap_id!r}"
    data = hashlib.sha256(name.encode()).digest() * (_BLOCK // 32)
    ebs.put_snapshot_block(
        SnapshotId=snap_id, BlockIndex=0, BlockData=data, DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
           lambda s: s == "completed", "snapshot completed", _cap(ctx, 300.0))
    _until(lambda: _blocks_listed(ebs, snap_id), bool, "snapshot blocks readable", _cap(ctx, 120.0))
    image_id = ec2.register_image(
        Name=name, Description=description, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag_list}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image_id: _retire_image(ctx, ec2, i), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned {image_id!r}"
    _until(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
           lambda s: s == "available", "image available", _cap(ctx, 300.0))
    return image_id


def _start_store(ec2, **kwargs) -> dict:
    """CreateStoreImageTask, retried only while the store's own snapshot read still misses it."""
    for attempt in range(8):
        try:
            return ec2.create_store_image_task(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequest" or "ListSnapshotBlocks" not in err["Message"] or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _stored(ctx, ec2, image_id: str) -> dict:
    """The newest store task of ``image_id`` once it is Completed or Failed."""

    def read():
        rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
        return rows[0] if rows else None

    return _until(read, lambda r: r is not None and r["StoreTaskState"] in ("Completed", "Failed"),
                  "store task terminal", _cap(ctx, 900.0), 5.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A store task packs the AMI into exactly one object named <ami-id>.bin in the bucket,
    carrying the AMI's name, description and owner as metadata and the requested object tags.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/store-restore-how-it-works.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-store-")
    description = f"archived copy of {name}"
    bucket = name.lower().replace("_", "-")[:63]
    _make_bucket(ctx, s3, bucket)
    image_id = _ami_with_data(ctx, ec2, ebs, name, description)
    expected_key = f"{image_id}.bin"

    started = _start_store(ec2, ImageId=image_id, Bucket=bucket,
                           S3ObjectTags=[{"Key": "purpose", "Value": "archive"}])
    assert started["ObjectKey"] == expected_key, (
        f"CreateStoreImageTask named object {started['ObjectKey']!r}, expected {expected_key!r}"
    )
    result = _stored(ctx, ec2, image_id)
    assert result["StoreTaskState"] == "Completed", (
        f"store task ended {result['StoreTaskState']!r}: {result.get('StoreTaskFailureReason')!r}"
    )
    assert (result["Bucket"], result["S3objectKey"]) == (bucket, expected_key), (
        f"DescribeStoreImageTasks reported {result['Bucket']!r}/{result['S3objectKey']!r}"
    )

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert keys == [expected_key], f"bucket holds {keys!r}, expected only {expected_key!r}"
    uploads = s3.list_multipart_uploads(Bucket=bucket).get("Uploads", [])
    assert uploads == [], f"{len(uploads)} multipart upload(s) left open after the store completed"

    head = s3.head_object(Bucket=bucket, Key=expected_key)
    assert head["ContentLength"] > 0, f"stored object is {head['ContentLength']!r} bytes"
    meta = head["Metadata"]
    want = {"ami-name": name, "ami-description": description, "ami-owner-account": ctx.account}
    got = {k: meta.get(k) for k in want}
    assert got == want, f"object metadata {got!r} does not carry the AMI's {want!r}"
    for stamp in ("ami-registration-date", "ami-store-date"):
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z", meta.get(stamp, "")), (
            f"metadata {stamp!r} is {meta.get(stamp)!r}, not an ISO-8601 UTC timestamp"
        )
    tag_set = s3.get_object_tagging(Bucket=bucket, Key=expected_key)["TagSet"]
    assert tag_set == [{"Key": "purpose", "Value": "archive"}], f"object tags are {tag_set!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
