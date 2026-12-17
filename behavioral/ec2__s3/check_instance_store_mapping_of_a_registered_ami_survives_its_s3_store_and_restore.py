"""instance-store-mapping-of-a-registered-ami-survives-its-s3-store-and-restore."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-store-mapping-of-a-registered-ami-survives-its-s3-store-and-restore"
GROUP = "ami-store"
SERVICES = ["ec2", "s3"]

CHUNK = 512 * 1024
ROOT = "/dev/xvda"
SCRATCH = "/dev/sdb"


@tags("cap:c3", "plane:data", "dp:api", "concern:data-plane", "concern:representation",
      "axis:happy-path")
def run(ctx) -> None:
    """An AMI registered with an instance store volume beside its root lists that ephemeral mapping,
    and the AMI restored from its S3 object lists the same mapping beside a new root snapshot.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/adding-instance-storage-ami.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ami-store-restore.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-amieph-").lower()
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))

    root_snap = _one_block_snapshot(ctx, ec2, ctx.client("ebs"))
    source = ec2.register_image(
        Name=ctx.unique_name("sim2real-xsvc-amieph-src-"), Architecture="x86_64",
        VirtualizationType="hvm", RootDeviceName=ROOT, EnaSupport=True,
        BlockDeviceMappings=[
            {"DeviceName": ROOT, "Ebs": {"SnapshotId": root_snap, "DeleteOnTermination": True}},
            {"DeviceName": SCRATCH, "VirtualName": "ephemeral0"},
        ],
        TagSpecifications=[{"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", source), f"RegisterImage returned ImageId {source!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.deregister_image(ImageId=source),
                             "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable"))
    registered = _poll(ctx, lambda: _image(ec2, source), lambda i: i["State"] == "available",
                       "registered AMI available", 300)
    assert _ephemeral(registered) == [(SCRATCH, "ephemeral0")], (
        f"registered AMI maps {registered['BlockDeviceMappings']!r}; expected {SCRATCH} on ephemeral0"
    )

    key = ec2.create_store_image_task(ImageId=source, Bucket=bucket)["ObjectKey"]
    assert re.fullmatch(re.escape(source) + r"\.bin", key), (
        f"CreateStoreImageTask returned ObjectKey {key!r}; expected {source}.bin"
    )
    ctx.on_cleanup(lambda: _store_done(ctx, ec2, source))
    _poll(ctx, lambda: ec2.describe_store_image_tasks(ImageIds=[source])["StoreImageTaskResults"],
          lambda r: len(r) == 1 and r[0]["StoreTaskState"] == "Completed",
          "store task Completed", 1200)
    stored = s3.head_object(Bucket=bucket, Key=key)
    assert stored["ContentLength"] > 0, f"stored AMI object {key!r} is empty: {stored!r}"

    copy_name = ctx.unique_name("sim2real-xsvc-amieph-copy-")
    copy = ec2.create_restore_image_task(Bucket=bucket, ObjectKey=key, Name=copy_name)["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", copy), f"CreateRestoreImageTask returned ImageId {copy!r}"
    ctx.on_cleanup(lambda: _drop_image_and_disks(ctx, ec2, copy))
    restored = _poll(ctx, lambda: _image(ec2, copy), lambda i: i["State"] == "available",
                     "restored AMI available", 1200)

    assert restored["ImageId"] == copy != source and restored["Name"] == copy_name, (
        f"restore produced {restored['ImageId']!r} named {restored['Name']!r}"
    )
    assert _ephemeral(restored) == [(SCRATCH, "ephemeral0")], (
        f"restored AMI maps {restored['BlockDeviceMappings']!r}; expected {SCRATCH} on ephemeral0"
    )
    roots = [m for m in restored["BlockDeviceMappings"] if m["DeviceName"] == ROOT and "Ebs" in m]
    assert len(roots) == 1 and re.fullmatch(r"snap-[0-9a-f]{8,17}", roots[0]["Ebs"]["SnapshotId"]) and (
        roots[0]["Ebs"]["SnapshotId"] != root_snap), (
        f"restored AMI root mapping is {roots!r}; expected one new snapshot on {ROOT}"
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _ephemeral(image):
    return sorted((m["DeviceName"], m["VirtualName"])
                  for m in image.get("BlockDeviceMappings", []) if m.get("VirtualName"))


def _poll(ctx, read, done, what, cap_s):
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _image(ec2, image_id):
    found = ec2.describe_images(ImageIds=[image_id])["Images"]
    assert len(found) == 1, f"DescribeImages for {image_id!r} returned {found!r}"
    assert found[0]["State"] not in ("failed", "error"), f"AMI {image_id!r} reads {found[0]!r}"
    return found[0]


def _one_block_snapshot(ctx, ec2, ebs):
    """A 1 GiB snapshot with its first block written; a store task needs a non-empty AMI."""
    snap = ebs.start_snapshot(VolumeSize=1, Description="sim2real ephemeral mapping root",
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["SnapshotId"]
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"StartSnapshot returned SnapshotId {snap!r}"
    ctx.on_cleanup(_teardown(lambda: _with_retry(lambda: ec2.delete_snapshot(SnapshotId=snap),
                                                 "InvalidSnapshot.InUse"),
                             "InvalidSnapshot.NotFound"))
    data = b"instance-store-mapping\n" * (CHUNK // 23) + b"\0" * (CHUNK % 23)
    ebs.put_snapshot_block(SnapshotId=snap, BlockIndex=0, BlockData=data, DataLength=CHUNK,
                           Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
                           ChecksumAlgorithm="SHA256")
    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=1)
    _poll(ctx, lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"],
          lambda s: s == "completed", "root snapshot completed", 600)
    # the block listing a store task reads can lag the completed state
    _poll(ctx, lambda: _listed_blocks(ebs, snap), bool, "root snapshot blocks listed", 180)
    return snap


def _listed_blocks(ebs, snap):
    # the block listing answers not-found until it has caught up with the completed snapshot
    try:
        return ebs.list_snapshot_blocks(SnapshotId=snap).get("Blocks", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []


def _with_retry(fn, code):
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))
    return None


def _store_done(ctx, ec2, image_id):
    """Wait for the store task to finish before its bucket is emptied."""
    _poll(ctx, lambda: ec2.describe_store_image_tasks(ImageIds=[image_id])["StoreImageTaskResults"],
          lambda r: all(t["StoreTaskState"] in ("Completed", "Failed") for t in r),
          "store task finished", 600)


def _drop_image_and_disks(ctx, ec2, image_id):
    image = _poll(ctx, lambda: ec2.describe_images(ImageIds=[image_id])["Images"],
                  lambda found: not found or found[0]["State"] != "pending",
                  "restored AMI settled", 600)
    snaps = [m["Ebs"]["SnapshotId"] for img in image for m in img.get("BlockDeviceMappings", [])
             if m.get("Ebs", {}).get("SnapshotId")]
    _teardown(lambda: ec2.deregister_image(ImageId=image_id),
              "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable")()
    for sid in snaps:
        _teardown(lambda s=sid: _with_retry(lambda: ec2.delete_snapshot(SnapshotId=s),
                                            "InvalidSnapshot.InUse"),
                  "InvalidSnapshot.NotFound")()


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
