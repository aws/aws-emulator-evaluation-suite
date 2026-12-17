"""store-image-task-writes-ami-id-bin-object-with-ami-user-metadata."""
from __future__ import annotations

import base64
import hashlib
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "store-image-task-writes-ami-id-bin-object-with-ami-user-metadata"
GROUP = "ami-store"
SERVICES = ["ec2", "s3"]

_BLOCK = 512 * 1024
_TERMINAL = ("Completed", "Failed")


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


def _wait(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget runs out."""
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 30, 10))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _snapshot_with_data(ctx, ec2, ebs) -> str:
    """A 1 GiB snapshot holding one written block, since a store task refuses an all-empty AMI."""
    snap = ebs.start_snapshot(
        VolumeSize=1,
        Description="sim2real store-image object check",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    payload = b"store-image-metadata" * (_BLOCK // 20) + b"\0" * (_BLOCK % 20)
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=0, BlockData=payload, DataLength=_BLOCK,
        Checksum=base64.b64encode(hashlib.sha256(payload).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=1)
    _wait(ctx, lambda: _snapshot_state(ec2, snap), lambda s: s == "completed",
          "snapshot completed", 600)
    # The block index the store task reads can trail the snapshot's completed state.
    _wait(ctx, lambda: _blocks_listed(ebs, snap), bool, "snapshot block index", 180)
    return snap


def _snapshot_state(ec2, snap: str) -> str:
    state = ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
    assert state != "error", f"snapshot {snap} entered state 'error'"
    return state


def _blocks_listed(ebs, snap: str) -> bool:
    try:
        return len(ebs.list_snapshot_blocks(SnapshotId=snap)["Blocks"]) == 1
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ValidationException"):
            return False
        raise


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _store_settled(ctx, ec2, ami: str) -> None:
    """Teardown step: let a store task finish before its AMI or bucket goes away."""
    _wait(ctx, lambda: ec2.describe_store_image_tasks(ImageIds=[ami])["StoreImageTaskResults"],
          lambda r: all(t["StoreTaskState"] in _TERMINAL for t in r), "store task settling", 600)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A store task to bucket/path writes one object, path/<ami-id>.bin, carrying the AMI's name,
    description, registration date and owner account and a store date as S3 user metadata, while
    its object tags are exactly the S3ObjectTags the request passed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/store-restore-how-it-works.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    ebs = ctx.client("ebs")

    bucket = ctx.unique_name("sim2real-xsvc-amistore-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    snap = _snapshot_with_data(ctx, ec2, ebs)
    ami_name = ctx.unique_name("sim2real-xsvc-amistore-")
    description = f"archived copy of {ami_name}"
    ami = ec2.register_image(
        Name=ami_name, Description=description, Architecture="x86_64",
        VirtualizationType="hvm", RootDeviceName="/dev/xvda", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap}}],
        TagSpecifications=[{"ResourceType": "image",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=ami), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{17}", ami), f"RegisterImage returned {ami!r}"
    image = _wait(ctx, lambda: _image(ec2, ami), lambda i: i["State"] == "available",
                  "AMI available", 300)

    prefix = "archive/2026"
    key = ec2.create_store_image_task(
        ImageId=ami, Bucket=f"{bucket}/{prefix}",
        S3ObjectTags=[{"Key": "workload", "Value": "batch-7"}],
    )["ObjectKey"]
    ctx.on_cleanup(lambda: _store_settled(ctx, ec2, ami))
    assert key == f"{prefix}/{ami}.bin", f"ObjectKey {key!r}, expected {prefix}/<ami-id>.bin"
    _wait(ctx, lambda: _store_task(ec2, ami), lambda t: t["StoreTaskState"] == "Completed",
          "store task Completed", 1500)

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert keys == [key], f"bucket holds {keys!r}, expected only the object at {key!r}"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] > 0, f"stored object is {head['ContentLength']} bytes"

    meta = head["Metadata"]
    expected_keys = {"ami-name", "ami-description", "ami-registration-date",
                     "ami-owner-account", "ami-store-date"}
    assert set(meta) == expected_keys, f"user metadata keys {sorted(meta)}, expected {sorted(expected_keys)}"
    assert meta["ami-name"] == ami_name, f"ami-name {meta['ami-name']!r}, expected {ami_name!r}"
    assert meta["ami-description"] == description, (
        f"ami-description {meta['ami-description']!r}, expected {description!r}"
    )
    assert meta["ami-owner-account"] == ctx.account, (
        f"ami-owner-account has {len(meta['ami-owner-account'])} chars and is not the caller's account"
    )
    registered = _instant(meta["ami-registration-date"])
    created = _instant(image["CreationDate"])
    assert registered.replace(microsecond=0) == created.replace(microsecond=0), (
        f"ami-registration-date {meta['ami-registration-date']!r} is not the AMI's CreationDate "
        f"{image['CreationDate']!r}"
    )
    stored = _instant(meta["ami-store-date"])
    assert stored >= registered, (
        f"ami-store-date {meta['ami-store-date']!r} precedes registration {meta['ami-registration-date']!r}"
    )

    tag_set = {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}
    assert tag_set == {"workload": "batch-7"}, f"object tags {tag_set!r}, expected the request's tag only"


def _instant(text: str) -> datetime:
    """An ISO-8601 UTC instant, its fraction cut to microseconds."""
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z", text)
    assert m, f"{text!r} is not an ISO-8601 UTC instant"
    base = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return base.replace(microsecond=int((m.group(2) or "0")[:6].ljust(6, "0")))


def _image(ec2, ami: str) -> dict:
    image = ec2.describe_images(ImageIds=[ami])["Images"][0]
    assert image["State"] != "failed", f"AMI failed: {image.get('StateReason')!r}"
    return image


def _store_task(ec2, ami: str) -> dict:
    results = ec2.describe_store_image_tasks(ImageIds=[ami])["StoreImageTaskResults"]
    assert len(results) == 1, f"{len(results)} store tasks listed for the AMI, expected 1"
    assert results[0]["StoreTaskState"] != "Failed", f"store task failed: {results[0]!r}"
    return results[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
