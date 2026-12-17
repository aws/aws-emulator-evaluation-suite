"""ami-stored-to-s3-and-restored-serves-original-snapshot-bytes."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ami-stored-to-s3-and-restored-serves-original-snapshot-bytes"
GROUP = "store-restore"
SERVICES = ["ebs", "ec2", "s3"]

_BLOCK = 524288  # the EBS direct API's one block size
_INDEX = 5  # a block away from the start, so placement is graded as well as content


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    return time.monotonic() + cap


def _wait_for(read, done, until: float, what: str):
    """Read until ``done`` holds; raise naming the last value when ``until`` passes."""
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _store_task(ec2, image_id: str):
    rows = ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]
    return rows[0] if rows else None


def _settle_store_then(ec2, image_id: str, until_s: float):
    """Before the AMI, its snapshot or the bucket go, let a store task that is still running end."""

    def settle() -> None:
        stop = time.monotonic() + until_s
        _wait_for(lambda: _store_task(ec2, image_id),
                  lambda r: r is None or r["StoreTaskState"] != "InProgress",
                  stop, "store task end before teardown")

    return settle


def _empty_and_drop_bucket(s3, bucket: str):
    def drop() -> None:
        for up in s3.list_multipart_uploads(Bucket=bucket).get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    return _teardown(drop, "NoSuchBucket")


def _drop_restored(ec2, image_id: str, until_s: float):
    """Let the restored AMI leave pending, deregister it, then delete the snapshots it made."""

    def drop() -> None:
        stop = time.monotonic() + until_s
        image = _wait_for(lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
                          lambda imgs: not imgs or imgs[0]["State"] != "pending",
                          stop, "restored AMI out of pending")
        snaps = [m["Ebs"]["SnapshotId"] for img in image for m in img.get("BlockDeviceMappings", [])
                 if m.get("Ebs", {}).get("SnapshotId")]
        _teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound")()
        for sid in snaps:
            _teardown(lambda s=sid: ec2.delete_snapshot(SnapshotId=s), "InvalidSnapshot.NotFound")()

    return drop


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An AMI stored to S3 and restored keeps its metadata and gets a new snapshot that serves,
    through the EBS direct API, the exact block bytes written into the original snapshot.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-store-restore.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/work-with-ami-store-restore.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-amirt-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    payload = os.urandom(_BLOCK)
    digest = base64.b64encode(hashlib.sha256(payload).digest()).decode()

    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag, Description=name, Timeout=60)["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"snapshot id has an unexpected form: {snap_id!r}"
    ebs.put_snapshot_block(SnapshotId=snap_id, BlockIndex=_INDEX, BlockData=payload,
                           DataLength=_BLOCK, Checksum=digest, ChecksumAlgorithm="SHA256")
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _wait_for(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
              lambda s: s == "completed", _deadline(ctx, 300), "source snapshot completed")
    # The store task reads the snapshot through the EBS direct API; wait until that API lists it.
    _wait_for(lambda: _block_indexes(ebs, snap_id), lambda ix: ix == [_INDEX],
              _deadline(ctx, 120), "source snapshot block listing")

    image_id = ec2.register_image(
        Name=name, Description=f"{name} source", Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True, BootMode="uefi",
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                              "Ebs": {"SnapshotId": snap_id, "DeleteOnTermination": True}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=image_id), "InvalidAMIID.NotFound"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"AMI id has an unexpected form: {image_id!r}"

    bucket = name.lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_empty_and_drop_bucket(s3, bucket))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    key = ec2.create_store_image_task(ImageId=image_id, Bucket=bucket)["ObjectKey"]
    ctx.on_cleanup(_settle_store_then(ec2, image_id, 600))
    assert key == f"{image_id}.bin", f"store task object key {key!r}, expected {image_id + '.bin'!r}"

    def store_done(row) -> bool:
        if row is not None and row["StoreTaskState"] == "Failed":
            raise AssertionError(f"store task failed: {row.get('StoreTaskFailureReason')!r}")
        return row is not None and row["StoreTaskState"] == "Completed"

    row = _wait_for(lambda: _store_task(ec2, image_id), store_done, _deadline(ctx, 900),
                    "store task Completed")
    seen = (row["AmiId"], row["Bucket"], row["S3objectKey"])
    assert seen == (image_id, bucket, key), (
        f"completed store task names (ami, bucket, key) {seen!r}, expected {(image_id, bucket, key)!r}")

    restored_name = f"{name}-restored"
    restored = ec2.create_restore_image_task(
        Bucket=bucket, ObjectKey=key, Name=restored_name,
        TagSpecifications=[{"ResourceType": "image", "Tags": tag},
                           {"ResourceType": "snapshot", "Tags": tag}],
    )["ImageId"]
    ctx.on_cleanup(_drop_restored(ec2, restored, 600))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", restored), f"restored AMI id has an unexpected form: {restored!r}"
    assert restored != image_id, "the restored AMI reused the stored AMI's id"

    def image_ready(imgs) -> bool:
        if imgs and imgs[0]["State"] == "failed":
            raise AssertionError(f"restored AMI failed: {imgs[0].get('StateReason')!r}")
        return bool(imgs) and imgs[0]["State"] == "available"

    img = _wait_for(lambda: ec2.describe_images(ImageIds=[restored])["Images"], image_ready,
                    _deadline(ctx, 900), "restored AMI available")[0]
    meta = (img["Name"], img.get("Description"), img["Architecture"], img["RootDeviceName"],
            img["VirtualizationType"], img.get("EnaSupport"), img.get("BootMode"))
    want = (restored_name, f"{name} source", "x86_64", "/dev/xvda", "hvm", True, "uefi")
    assert meta == want, f"restored AMI metadata {meta!r}, expected {want!r}"

    maps = [m for m in img["BlockDeviceMappings"] if m.get("Ebs", {}).get("SnapshotId")]
    assert [m["DeviceName"] for m in maps] == ["/dev/xvda"], (
        f"restored AMI maps snapshots on {[m['DeviceName'] for m in maps]!r}, expected ['/dev/xvda']")
    new_snap = maps[0]["Ebs"]["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", new_snap) and new_snap != snap_id, (
        f"restored AMI's snapshot {new_snap!r} is not a new snapshot id")
    assert maps[0]["Ebs"].get("VolumeSize") == 1, f"restored volume size {maps[0]['Ebs'].get('VolumeSize')!r}, expected 1"

    indexes = _wait_for(lambda: _block_indexes(ebs, new_snap), lambda ix: bool(ix),
                        _deadline(ctx, 120), "restored snapshot block listing")
    assert _INDEX in indexes, f"restored snapshot lists blocks {indexes!r}, expected block {_INDEX}"
    token = next(b["BlockToken"] for b in _blocks(ebs, new_snap) if b["BlockIndex"] == _INDEX)
    got = ebs.get_snapshot_block(SnapshotId=new_snap, BlockIndex=_INDEX, BlockToken=token)
    data = got["BlockData"].read()
    assert data == payload, (
        f"restored block {_INDEX} differs from the written bytes: {len(data)} bytes, "
        f"sha256 {hashlib.sha256(data).hexdigest()} vs {hashlib.sha256(payload).hexdigest()}")
    assert (got["ChecksumAlgorithm"], got["Checksum"]) == ("SHA256", digest), (
        f"restored block checksum {(got['ChecksumAlgorithm'], got['Checksum'])!r}, expected {('SHA256', digest)!r}")


def _blocks(ebs, snapshot_id: str) -> list:
    out, kw = [], {}
    while True:
        page = ebs.list_snapshot_blocks(SnapshotId=snapshot_id, **kw)
        out.extend(page.get("Blocks", []))
        if not page.get("NextToken"):
            return out
        kw = {"NextToken": page["NextToken"]}


def _block_indexes(ebs, snapshot_id: str) -> list:
    try:
        return sorted(b["BlockIndex"] for b in _blocks(ebs, snapshot_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
