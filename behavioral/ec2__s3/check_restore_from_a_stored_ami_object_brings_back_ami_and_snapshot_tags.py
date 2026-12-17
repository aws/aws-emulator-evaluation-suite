"""restore-from-a-stored-ami-object-brings-back-ami-and-snapshot-tags."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-a-stored-ami-object-brings-back-ami-and-snapshot-tags"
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
        Description="sim2real store-restore tag check",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "layer", "Value": "root-disk"}],
    )["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    payload = bytes(range(256)) * (_BLOCK // 256)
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


def _restored_image(ec2, ami: str) -> dict:
    image = ec2.describe_images(ImageIds=[ami])["Images"][0]
    assert image["State"] != "failed", f"restored AMI failed: {image.get('StateReason')!r}"
    return image


def _user_tags(resource: dict) -> dict:
    """The resource's tags as a dict, leaving out the reserved aws: system tags AWS may add."""
    return {t["Key"]: t["Value"] for t in resource.get("Tags", []) if not t["Key"].startswith("aws:")}


def _drop_restored(ctx, ec2, ami: str) -> None:
    """Teardown: once the restore settles, deregister the restored AMI and delete its snapshots."""
    try:
        image = _wait(ctx, lambda: ec2.describe_images(ImageIds=[ami])["Images"][0],
                      lambda i: i["State"] != "pending", "restored AMI settling", 600)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidAMIID.NotFound":
            return
        raise
    snaps = [m["Ebs"]["SnapshotId"] for m in image.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    ec2.deregister_image(ImageId=ami)
    for snap in snaps:
        _teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An AMI stored to S3 and restored from that object comes back as a new AMI that carries the
    original AMI's tags, on a new snapshot that carries the original snapshot's tags.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/store-restore-how-it-works.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    ebs = ctx.client("ebs")

    bucket = ctx.unique_name("sim2real-xsvc-amirestore-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))

    snap = _snapshot_with_data(ctx, ec2, ebs)
    source = ec2.register_image(
        Name=ctx.unique_name("sim2real-xsvc-amisrc-"), Architecture="x86_64",
        VirtualizationType="hvm", RootDeviceName="/dev/xvda", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "release", "Value": "r42"}]}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    _wait(ctx, lambda: _restored_image(ec2, source), lambda i: i["State"] == "available",
          "source AMI available", 300)

    key = ec2.create_store_image_task(ImageId=source, Bucket=bucket)["ObjectKey"]
    ctx.on_cleanup(lambda: _store_settled(ctx, ec2, source))
    assert key == f"{source}.bin", f"ObjectKey {key!r}, expected <ami-id>.bin"
    _wait(ctx, lambda: ec2.describe_store_image_tasks(ImageIds=[source])["StoreImageTaskResults"],
          lambda r: len(r) == 1 and r[0]["StoreTaskState"] == "Completed", "store task Completed", 1500)

    restored_name = ctx.unique_name("sim2real-xsvc-amirest-")
    restored = ec2.create_restore_image_task(Bucket=bucket, ObjectKey=key, Name=restored_name)["ImageId"]
    ctx.on_cleanup(lambda: _drop_restored(ctx, ec2, restored))
    assert restored != source, "the restore reused the source AMI's id instead of minting a new one"
    image = _wait(ctx, lambda: _restored_image(ec2, restored), lambda i: i["State"] == "available",
                  "restored AMI available", 1500)

    assert image["Name"] == restored_name, f"restored AMI name {image['Name']!r}, expected {restored_name!r}"
    image_tags = _user_tags(image)
    want_image = {"sim2real": CHECK, "release": "r42"}
    assert image_tags == want_image, f"restored AMI tags {image_tags!r}, expected {want_image!r}"
    disks = [m["Ebs"]["SnapshotId"] for m in image["BlockDeviceMappings"] if "Ebs" in m]
    assert len(disks) == 1 and disks[0] != snap, (
        f"restored AMI maps {len(disks)} snapshot(s); expected one new snapshot, not the source's"
    )
    copy = ec2.describe_snapshots(SnapshotIds=disks)["Snapshots"][0]
    snap_tags = _user_tags(copy)
    want_snap = {"sim2real": CHECK, "layer": "root-disk"}
    assert snap_tags == want_snap, f"restored snapshot tags {snap_tags!r}, expected {want_snap!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
