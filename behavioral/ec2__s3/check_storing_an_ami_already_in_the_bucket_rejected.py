"""storing-an-ami-already-in-the-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storing-an-ami-already-in-the-bucket-rejected"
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


def _stored(ctx, ec2, image_id: str, key: str) -> dict:
    """The store task of ``image_id`` writing object ``key``, once it is Completed or Failed."""

    def read():
        rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
        return next((r for r in rows if r.get("S3objectKey") == key), None)

    return _until(read, lambda r: r is not None and r["StoreTaskState"] in ("Completed", "Failed"),
                  "store task terminal", _cap(ctx, 900.0), 5.0)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _keys(s3, bucket: str) -> list[str]:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Storing an AMI to an object key it already occupies is refused with InvalidRequest, while
    the same AMI under a path appended to the bucket name stores as <path>/<ami-id>.bin.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/store-restore-how-it-works.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-store-restore.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-dupstore-")
    bucket = name.lower().replace("_", "-")[:63]
    _make_bucket(ctx, s3, bucket)
    image_id = _ami_with_data(ctx, ec2, ebs, name, f"duplicate store of {name}")
    root_key = f"{image_id}.bin"

    first = _start_store(ec2, ImageId=image_id, Bucket=bucket)
    assert first["ObjectKey"] == root_key, f"first store named {first['ObjectKey']!r}, not {root_key!r}"
    done = _stored(ctx, ec2, image_id, root_key)
    assert done["StoreTaskState"] == "Completed", f"first store ended {done!r}"
    assert _keys(s3, bucket) == [root_key], f"after the first store the bucket holds {_keys(s3, bucket)!r}"

    got = _error(lambda: ec2.create_store_image_task(ImageId=image_id, Bucket=bucket))
    assert got == ("InvalidRequest", "The AMI already exists in the bucket. You can't create "
                   "multiple copies of an AMI in the same S3 bucket."), f"repeat store gave {got!r}"
    rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    assert all(r["StoreTaskState"] != "InProgress" for r in rows), (
        f"the refused store left a task running: {[r['StoreTaskState'] for r in rows]!r}"
    )
    assert _keys(s3, bucket) == [root_key], f"after the refusal the bucket holds {_keys(s3, bucket)!r}"

    path_key = f"p1/p2/{image_id}.bin"
    second = _start_store(ec2, ImageId=image_id, Bucket=f"{bucket}/p1/p2")
    assert second["ObjectKey"] == path_key, (
        f"store under a bucket path named {second['ObjectKey']!r}, expected {path_key!r}"
    )
    done = _stored(ctx, ec2, image_id, path_key)
    assert done["StoreTaskState"] == "Completed", f"store under the path ended {done!r}"
    assert (done["Bucket"], done["S3objectKey"]) == (bucket, path_key), (
        f"DescribeStoreImageTasks reported {done['Bucket']!r}/{done['S3objectKey']!r}"
    )
    keys = _keys(s3, bucket)
    assert keys == sorted([root_key, path_key]), f"bucket holds {keys!r}, expected both copies"
    head = s3.head_object(Bucket=bucket, Key=path_key)
    assert head["Metadata"].get("ami-name") == name, f"path copy metadata is {head['Metadata']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
