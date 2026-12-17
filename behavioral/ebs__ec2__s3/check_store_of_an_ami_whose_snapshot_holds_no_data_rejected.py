"""store-of-an-ami-whose-snapshot-holds-no-data-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "store-of-an-ami-whose-snapshot-holds-no-data-rejected"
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


def _listable(ebs, snapshot_id: str) -> bool:
    try:
        ebs.list_snapshot_blocks(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _tasks(ec2, image_id: str) -> list:
    return ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"]


def _keys(s3, bucket: str) -> list:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))


def _image(ctx, ec2, ebs, name: str, tag: list, block: bytes | None) -> str:
    """A 1 GiB EBS-backed image whose snapshot holds ``block`` at index 0, or nothing."""
    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag, Description=name)["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap_id),
                             "InvalidSnapshot.NotFound"))
    assert _SNAP_ID.fullmatch(snap_id), f"started snapshot id {snap_id!r} is not snap-<hex>"
    if block is not None:
        ebs.put_snapshot_block(
            SnapshotId=snap_id, BlockIndex=0, BlockData=block, DataLength=len(block),
            Checksum=base64.b64encode(hashlib.sha256(block).digest()).decode(),
            ChecksumAlgorithm="SHA256",
        )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=0 if block is None else 1)
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
           lambda s: s in ("completed", "error"), _cap(ctx, 300.0), f"snapshot of {name} done")
    _until(lambda: _listable(ebs, snap_id), bool, _cap(ctx, 120.0),
           f"snapshot of {name} visible to the direct API")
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
                   lambda s: s in ("available", "failed"), _cap(ctx, 300.0), f"{name} available")
    assert state == "available", f"image {name} ended {state!r}, expected 'available'"
    return image_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Storing an AMI whose only snapshot has no blocks written is refused with InvalidRequest,
    lists a Failed task and writes nothing to the bucket, while an AMI whose snapshot holds
    one block stores there.
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-amiempty-").lower()
    tag = [{"Key": "sim2real", "Value": name}]

    blank = _image(ctx, ec2, ebs, f"{name}-blank", tag, None)
    block = (hashlib.sha256(name.encode()).digest() * (_BLOCK // 32))[:_BLOCK]
    written = _image(ctx, ec2, ebs, f"{name}-written", tag, block)
    assert blank != written, f"both images were registered as {blank!r}"

    bucket = name
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def drop_bucket() -> None:
        _until(lambda: _tasks(ec2, written),
               lambda ts: all(t["StoreTaskState"] in ("Completed", "Failed") for t in ts),
               _cap(ctx, _TASK_WAIT_S, margin=30.0), "store task settled before the bucket goes")
        for key in _keys(s3, bucket):
            s3.delete_object(Bucket=bucket, Key=key)
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))

    code, message = _refusal(lambda: ec2.create_store_image_task(ImageId=blank, Bucket=bucket))
    assert code == "InvalidRequest", f"storing the image with an empty snapshot gave {code!r}"
    assert message == "The AMI snapshots do not contain any data.", (
        f"empty-snapshot store refused with message {message!r}"
    )
    blank_tasks = _tasks(ec2, blank)
    # The refused request is recorded as a task that failed at once, with the refusal's reason.
    seen = [(t.get("Bucket"), t.get("StoreTaskState"), t.get("StoreTaskFailureReason"),
             t.get("ProgressPercentage")) for t in blank_tasks]
    assert seen == [(bucket, "Failed", message, 0)], (
        f"tasks listed for the refused store: {[s[1:] for s in seen]!r}"
    )
    assert _keys(s3, bucket) == [], "the refused store wrote an object into the bucket"

    key = ec2.create_store_image_task(ImageId=written, Bucket=bucket)["ObjectKey"]
    assert key == f"{written}.bin", f"store task names object {key!r}, expected <image id>.bin"
    done = _until(lambda: _tasks(ec2, written),
                  lambda ts: bool(ts) and ts[0]["StoreTaskState"] in ("Completed", "Failed"),
                  _cap(ctx, _TASK_WAIT_S), "store of the written image finished")
    assert done[0]["StoreTaskState"] == "Completed", (
        f"store ended {done[0]['StoreTaskState']!r}: {done[0].get('StoreTaskFailureReason')!r}"
    )
    stored = _until(lambda: _keys(s3, bucket), lambda ks: key in ks, _cap(ctx, 60.0),
                    "stored object listed")
    assert stored == [key], f"bucket holds {stored!r}, expected only [{key!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
