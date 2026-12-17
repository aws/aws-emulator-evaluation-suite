"""restore-without-a-name-while-the-source-image-keeps-it-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-without-a-name-while-the-source-image-keeps-it-rejected"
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


def _store_task(ec2, image_id: str):
    tasks = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    return tasks[0] if tasks else None


def _named(ec2, image_name: str) -> list:
    """Ids of this account's images carrying ``image_name``."""
    images = ec2.describe_images(Owners=["self"],
                                 Filters=[{"Name": "name", "Values": [image_name]}])["Images"]
    return sorted(i["ImageId"] for i in images)


def _drop_bucket(ctx, s3, ec2, bucket: str, image_id: str) -> None:
    _until(lambda: _store_task(ec2, image_id),
           lambda t: t is None or t["StoreTaskState"] in ("Completed", "Failed"),
           _cap(ctx, _TASK_WAIT_S, margin=30.0), "store task settled before the bucket goes")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_restored(ctx, ec2, image_id: str) -> None:
    """Wait for the restored image to leave pending, then deregister it and its snapshots."""
    images = _until(lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
                    lambda imgs: not imgs or imgs[0]["State"] != "pending",
                    _cap(ctx, _TASK_WAIT_S, margin=30.0), "restored image left pending")
    if not images:
        return
    snaps = [m["Ebs"]["SnapshotId"] for m in images[0].get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    _teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    for sid in snaps:
        _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A restore with no Name takes the stored image's name, so while that image is still
    registered it is refused with InvalidAMIName.Duplicate and creates no image; the same
    restore with a fresh Name succeeds.
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-aminame-").lower()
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

    source = ec2.register_image(
        Name=name, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source),
                             "InvalidAMIID.NotFound"))
    assert _AMI_ID.fullmatch(source), f"registered image id {source!r} is not ami-<hex>"
    state = _until(lambda: ec2.describe_images(ImageIds=[source])["Images"][0]["State"],
                   lambda s: s in ("available", "failed"), _cap(ctx, 300.0), "image available")
    assert state == "available", f"source image ended {state!r}, expected 'available'"

    bucket = name
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(ctx, s3, ec2, bucket, source), "NoSuchBucket"))

    key = ec2.create_store_image_task(ImageId=source, Bucket=bucket)["ObjectKey"]
    assert key == f"{source}.bin", f"store task names object {key!r}, expected <image id>.bin"
    task = _until(lambda: _store_task(ec2, source),
                  lambda t: t is not None and t["StoreTaskState"] in ("Completed", "Failed"),
                  _cap(ctx, _TASK_WAIT_S), "store task finished")
    assert task["StoreTaskState"] == "Completed", (
        f"store task ended {task['StoreTaskState']!r}: {task.get('StoreTaskFailureReason')!r}"
    )

    snapshot_tags = [{"ResourceType": "snapshot", "Tags": tag},
                     {"ResourceType": "image", "Tags": tag}]
    code, message = _refusal(lambda: ec2.create_restore_image_task(
        Bucket=bucket, ObjectKey=key, TagSpecifications=snapshot_tags))
    assert code == "InvalidAMIName.Duplicate", f"a nameless restore gave {code!r}"
    # AWS appends the taken name directly after the sentence.
    assert message == f"The AMI name is taken. Specify a different AMI name.{name}", (
        f"nameless restore refused with message {message!r}"
    )
    holders = _named(ec2, name)
    assert holders == [source], f"images named {name!r} after the refusal: {holders!r}"
    leaked = ec2.describe_snapshots(OwnerIds=["self"],
                                    Filters=[{"Name": "tag:sim2real", "Values": [name]}])
    extra = sorted(s["SnapshotId"] for s in leaked["Snapshots"] if s["SnapshotId"] != snap_id)
    assert extra == [], f"the refused restore left snapshots {len(extra)}"

    fresh = f"{name}-renamed"
    restored = ec2.create_restore_image_task(
        Bucket=bucket, ObjectKey=key, Name=fresh, TagSpecifications=snapshot_tags)["ImageId"]
    ctx.on_cleanup(lambda: _drop_restored(ctx, ec2, restored))
    assert _AMI_ID.fullmatch(restored), f"restored image id {restored!r} is not ami-<hex>"
    assert restored != source, "the renamed restore reused the source image id"
    image = _until(lambda: ec2.describe_images(ImageIds=[restored])["Images"][0],
                   lambda i: i["State"] in ("available", "failed"),
                   _cap(ctx, _TASK_WAIT_S), "restored image available")
    assert image["State"] == "available", (
        f"restored image ended {image['State']!r}: {image.get('StateReason')!r}"
    )
    _until(lambda: _named(ec2, fresh), lambda ids: ids == [restored], _cap(ctx, 60.0),
           f"the restored image listed alone under {fresh!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
