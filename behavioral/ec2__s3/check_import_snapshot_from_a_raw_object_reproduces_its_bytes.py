"""import-snapshot-from-a-raw-object-reproduces-its-bytes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-from-a-raw-object-reproduces-its-bytes"
GROUP = "vm-import"
SERVICES = ["ec2", "s3"]

_BLOCK = 512 * 1024
_BLOCKS = 2
_DISK_KEY = "disks/data.raw"


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo``; any error other than the resource's not-found ``codes`` raises."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _call


def _poll(read, stop_when, *, ctx, what: str, cap_s: float):
    """Bounded poll: first read at once, then 2 s growing to 15 s; raises naming ``what``."""
    left = ctx.time_left()
    limit_s = cap_s if left is None else max(5.0, min(cap_s, left - 150.0))
    end = time.monotonic() + limit_s
    nap = 2.0
    while True:
        got = read()
        if stop_when(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {got!r} after {limit_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _disk_block(i: int) -> bytes:
    """Block ``i`` of the raw disk: its own repeated marker, so each block's bytes are distinct."""
    marker = f"raw-disk-block-{i}|".encode()
    return (marker * (_BLOCK // len(marker) + 1))[:_BLOCK]


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _task(ec2, task_id: str) -> dict:
    return ec2.describe_import_snapshot_tasks(ImportTaskIds=[task_id])["ImportSnapshotTasks"][0]


def _finish_import(ec2, task_id: str) -> None:
    """Cancel the task unless it already ended, wait for its end, then delete its snapshot."""
    detail = _task(ec2, task_id)["SnapshotTaskDetail"]
    if detail.get("Status") not in ("completed", "deleted"):
        try:
            ec2.cancel_import_task(ImportTaskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidConversionTaskId":
                raise
    deadline = time.monotonic() + 240
    pause = 2.0
    while detail.get("Status") not in ("completed", "deleted"):
        if time.monotonic() > deadline:
            raise AssertionError(f"import task never ended: {detail!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        detail = _task(ec2, task_id)["SnapshotTaskDetail"]
    if detail.get("SnapshotId"):
        try:
            ec2.delete_snapshot(SnapshotId=detail["SnapshotId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ImportSnapshot of a RAW disk in the caller's bucket reports the disk's task detail and
    completes to an EBS snapshot whose blocks hold exactly the bytes of the S3 object.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-rawimp-")
    bucket = name.lower()

    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    disk = b"".join(_disk_block(i) for i in range(_BLOCKS))
    s3.put_object(Bucket=bucket, Key=_DISK_KEY, Body=disk)

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "vmie.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:Externalid": "vmimport", "aws:SourceAccount": ctx.account}},
        }],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(_gone_ok(lambda: _remove_role(iam, name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["ec2:ModifySnapshotAttribute", "ec2:CopySnapshot", "ec2:RegisterImage", "ec2:Describe*"],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="disk-import", PolicyDocument=json.dumps(access))

    request = {
        "Description": name,
        "DiskContainer": {
            "Description": name,
            "Format": "RAW",
            "UserBucket": {"S3Bucket": bucket, "S3Key": _DISK_KEY},
        },
        "RoleName": name,
        "TagSpecifications": [
            {"ResourceType": "import-snapshot-task", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    }
    # A new role takes a while to become usable by the import service; retry only that refusal.
    started = None
    for attempt in range(8):
        try:
            started = ec2.import_snapshot(**request)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameter" or name not in err.get("Message", ""):
                raise
            time.sleep(min(2.0 * 2**attempt, 30.0))
    assert started is not None, "the import role never became usable"
    task_id = started["ImportTaskId"]
    ctx.on_cleanup(lambda: _finish_import(ec2, task_id))
    assert task_id.startswith("import-snap-"), f"ImportTaskId {task_id!r}"

    begun = started["SnapshotTaskDetail"]
    source = {"S3Bucket": bucket, "S3Key": _DISK_KEY}
    assert started["Description"] == name, f"task Description {started['Description']!r}, expected {name!r}"
    assert (begun["Format"], begun["UserBucket"]) == ("RAW", source), (
        f"starting task detail names {begun.get('Format')!r} from {begun.get('UserBucket')!r}"
    )
    assert begun["Status"] in ("active", "completed"), f"starting task status {begun['Status']!r}"
    progress = begun.get("Progress")
    assert isinstance(progress, str) and progress.isdigit() and int(progress) <= 100, (
        f"starting task reports Progress {progress!r}, expected a whole percentage"
    )

    def _read_task() -> dict:
        seen = _task(ec2, task_id)
        if seen["SnapshotTaskDetail"].get("Status") == "deleted":
            raise AssertionError(f"the import task ended without a snapshot: {seen['SnapshotTaskDetail']!r}")
        return seen

    final = _poll(
        _read_task,
        lambda t: t["SnapshotTaskDetail"].get("Status") == "completed",
        ctx=ctx,
        what="import task completed",
        cap_s=1500,
    )["SnapshotTaskDetail"]
    snap_id = final["SnapshotId"]
    assert snap_id.startswith("snap-"), f"completed task names snapshot {snap_id!r}"
    ec2.create_tags(Resources=[snap_id], Tags=[{"Key": "sim2real", "Value": name}])
    assert (final["Format"], final["UserBucket"]) == ("RAW", source), (
        f"completed task detail names {final.get('Format')!r} from {final.get('UserBucket')!r}"
    )
    assert final["DiskImageSize"] == float(len(disk)), (
        f"completed task reports DiskImageSize {final['DiskImageSize']!r}, the object is {len(disk)} bytes"
    )

    snap = ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]
    assert (snap["State"], snap["VolumeSize"]) == ("completed", 1), (
        f"imported snapshot is {snap['State']!r} at {snap['VolumeSize']!r} GiB, expected completed at 1 GiB"
    )
    listed = ebs.list_snapshot_blocks(SnapshotId=snap_id)["Blocks"]
    indexes = [b["BlockIndex"] for b in listed]
    assert indexes == list(range(_BLOCKS)), f"imported snapshot holds blocks {indexes!r}, expected 0..{_BLOCKS - 1}"
    for b in listed:
        body = ebs.get_snapshot_block(
            SnapshotId=snap_id, BlockIndex=b["BlockIndex"], BlockToken=b["BlockToken"]
        )["BlockData"].read()
        assert body == _disk_block(b["BlockIndex"]), (
            f"block {b['BlockIndex']} of the snapshot ({len(body)} bytes) differs from that block of the object"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
