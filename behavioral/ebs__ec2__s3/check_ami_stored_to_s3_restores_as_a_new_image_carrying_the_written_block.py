"""ami-stored-to-s3-restores-as-a-new-image-carrying-the-written-block."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ami-stored-to-s3-restores-as-a-new-image-carrying-the-written-block"
GROUP = "image-archive"
SERVICES = ["ebs", "ec2", "s3"]

# The EBS direct APIs read and write snapshots in fixed 512 KiB blocks.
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


def _cap(ctx, wanted: float, margin: float = 120.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until(probe, done, timeout_s: float, what: str, interval_s: float = 2.0):
    """Poll ``probe`` until ``done(value)`` holds; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last seen {last!r}")
        time.sleep(interval_s)


def _payload(seed: str) -> bytes:
    """One block of content derived from the run's own name."""
    digest = hashlib.sha256(seed.encode()).digest()
    return (digest * (_BLOCK // len(digest) + 1))[:_BLOCK]


def _blocks(ebs, snapshot_id: str):
    """The snapshot's allocated blocks, or None while the direct API cannot see it yet."""
    try:
        resp = ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return resp


def _store_state(ec2, image_id: str):
    tasks = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    return tasks[0] if tasks else None


def _empty_bucket_after_store(ctx, s3, ec2, bucket: str, image_id: str) -> None:
    _until(
        lambda: _store_state(ec2, image_id),
        lambda t: t is None or t["StoreTaskState"] in ("Completed", "Failed"),
        _cap(ctx, _TASK_WAIT_S, margin=30.0),
        "store task settled before the bucket is removed",
    )
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    s3.delete_bucket(Bucket=bucket)


def _remove_restored(ctx, ec2, image_id: str) -> None:
    """Wait for the restored image to leave pending, then deregister it and drop its snapshots."""
    image = _until(
        lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
        lambda imgs: not imgs or imgs[0]["State"] != "pending",
        _cap(ctx, _TASK_WAIT_S, margin=30.0),
        "restored image left pending",
    )
    if not image:
        return
    snaps = [
        m["Ebs"]["SnapshotId"]
        for m in image[0].get("BlockDeviceMappings", [])
        if m.get("Ebs", {}).get("SnapshotId")
    ]
    _teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
    for sid in snaps:
        _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


@tags(
    "axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:e2e",
    "concern:representation", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """An AMI stored to S3 lands as one object carrying the requested S3 tags, and restoring
    that object yields a new image with the original description whose root snapshot holds
    exactly the block written into the source snapshot.
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-amiarc-").lower()
    tag = [{"Key": "sim2real", "Value": name}]
    content = _payload(name)

    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag, Description=name)["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id),
                             "InvalidSnapshot.NotFound"))
    assert _SNAP_ID.fullmatch(snap_id), f"started snapshot id {snap_id!r} is not snap-<hex>"
    ebs.put_snapshot_block(
        SnapshotId=snap_id, BlockIndex=0, BlockData=content, DataLength=len(content),
        Checksum=base64.b64encode(hashlib.sha256(content).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
           lambda s: s in ("completed", "error"), _cap(ctx, 300.0), "source snapshot completed")
    # Store and restore read snapshots through the direct API, which can trail the EC2 view.
    _until(lambda: _blocks(ebs, snap_id), lambda r: r is not None, _cap(ctx, 120.0),
           "source snapshot visible to the direct API")

    description = f"archived root for {name}"
    source_image = ec2.register_image(
        Name=name, Description=description, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source_image),
                             "InvalidAMIID.NotFound"))
    assert _AMI_ID.fullmatch(source_image), f"registered image id {source_image!r} is not ami-<hex>"
    state = _until(lambda: ec2.describe_images(ImageIds=[source_image])["Images"][0]["State"],
                   lambda s: s in ("available", "failed"), _cap(ctx, 300.0),
                   "source image available")
    assert state == "available", f"source image ended {state!r}, expected 'available'"

    bucket = name
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_after_store(ctx, s3, ec2, bucket, source_image),
                             "NoSuchBucket"))

    object_tag = {"Key": "archive-of", "Value": name}
    key = ec2.create_store_image_task(
        ImageId=source_image, Bucket=bucket, S3ObjectTags=[object_tag]
    )["ObjectKey"]
    assert key == f"{source_image}.bin", f"store task names object {key!r}, expected the image id"

    stored = _until(lambda: _store_state(ec2, source_image),
                    lambda t: t is not None and t["StoreTaskState"] in ("Completed", "Failed"),
                    _cap(ctx, _TASK_WAIT_S), "store task finished", interval_s=2.0)
    assert stored["StoreTaskState"] == "Completed", (
        f"store task ended {stored['StoreTaskState']!r}: {stored.get('StoreTaskFailureReason')!r}"
    )
    assert (stored["Bucket"], stored["S3objectKey"]) == (bucket, key), (
        f"store task reports {(stored['Bucket'], stored['S3objectKey'])!r}"
    )

    listed = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
              for o in page.get("Contents", [])]
    assert listed == [key], f"bucket holds {listed!r}, expected the one stored object {key!r}"
    tagset = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert object_tag in tagset, f"stored object's tags are {tagset!r}, missing {object_tag!r}"

    restored_name = f"{name}-restored"
    restored = ec2.create_restore_image_task(
        Bucket=bucket, ObjectKey=key, Name=restored_name,
        TagSpecifications=[{"ResourceType": "image", "Tags": tag},
                           {"ResourceType": "snapshot", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(lambda: _remove_restored(ctx, ec2, restored))
    assert _AMI_ID.fullmatch(restored), f"restored image id {restored!r} is not ami-<hex>"
    assert restored != source_image, "restore reused the source image id"

    image = _until(lambda: ec2.describe_images(ImageIds=[restored])["Images"][0],
                   lambda i: i["State"] in ("available", "failed"),
                   _cap(ctx, _TASK_WAIT_S), "restored image available")
    assert image["State"] == "available", (
        f"restored image ended {image['State']!r}: {image.get('StateReason')!r}"
    )
    assert (image["Name"], image.get("Description")) == (restored_name, description), (
        f"restored image has name/description {(image['Name'], image.get('Description'))!r}"
    )
    assert image["RootDeviceName"] == "/dev/xvda", f"root device is {image['RootDeviceName']!r}"
    roots = [m for m in image["BlockDeviceMappings"] if m["DeviceName"] == "/dev/xvda"]
    assert len(roots) == 1 and roots[0]["Ebs"]["VolumeSize"] == 1, (
        f"restored root mapping is {roots!r}, expected one 1 GiB EBS root"
    )
    new_snap = roots[0]["Ebs"]["SnapshotId"]
    assert _SNAP_ID.fullmatch(new_snap), f"restored root snapshot id {new_snap!r} is not snap-<hex>"
    assert new_snap != snap_id, "restored image points at the source snapshot"
    snap_tags = ec2.describe_snapshots(SnapshotIds=[new_snap])["Snapshots"][0].get("Tags", [])
    assert tag[0] in snap_tags, f"restored snapshot tags are {snap_tags!r}, missing {tag[0]!r}"

    listing = _until(lambda: _blocks(ebs, new_snap), lambda r: r is not None,
                     _cap(ctx, 120.0), "restored snapshot visible to the direct API")
    indexes = sorted(b["BlockIndex"] for b in listing["Blocks"])
    assert indexes == [0], f"restored snapshot allocates blocks {indexes!r}, expected [0]"
    token = listing["Blocks"][0]["BlockToken"]
    got = ebs.get_snapshot_block(SnapshotId=new_snap, BlockIndex=0, BlockToken=token)
    data = got["BlockData"].read()
    assert data == content, (
        f"restored block 0 differs: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"
        f" versus written {hashlib.sha256(content).hexdigest()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
