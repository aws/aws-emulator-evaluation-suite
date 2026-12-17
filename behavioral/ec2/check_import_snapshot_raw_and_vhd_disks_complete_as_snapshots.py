"""import-snapshot-raw-and-vhd-disks-complete-as-snapshots."""
from __future__ import annotations

import json
import re
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-raw-and-vhd-disks-complete-as-snapshots"
GROUP = "vm-import"
SERVICES = ["ec2"]

_MIB = 1024 * 1024
_TERMINAL = ("completed", "deleted")


def _fixed_vhd_footer(size: int, disk_id: bytes) -> bytes:
    """The 512-byte footer that turns ``size`` raw bytes into a fixed-size VHD (disk type 2)."""
    sectors = size // 512
    per_track = 17
    cyl_heads = sectors // per_track
    heads = max(4, (cyl_heads + 1023) // 1024)
    if cyl_heads >= heads * 1024 or heads > 16:
        per_track, heads = 31, 16
        cyl_heads = sectors // per_track
    if cyl_heads >= heads * 1024:
        per_track, heads = 63, 16
        cyl_heads = sectors // per_track
    body = struct.pack(
        ">8sIIQI4sI4sQQHBBII16sB", b"conectix", 2, 0x00010000, 0xFFFFFFFFFFFFFFFF, 0,
        b"chk ", 0x00010000, b"Wi2k", size, size, cyl_heads // heads, heads, per_track, 2, 0,
        disk_id, 0,
    ).ljust(512, b"\0")
    checksum = (~sum(body)) & 0xFFFFFFFF
    return body[:64] + struct.pack(">I", checksum) + body[68:]


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-snapimp-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_bucket_and_delete(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _import_role(ctx, iam, bucket: str) -> str:
    """A role the VM Import service assumes to read this bucket and write the snapshot."""
    role = ctx.unique_name("sim2real-snapimp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "vmie.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:Externalid": "vmimport"}},
        }],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["ec2:ModifySnapshotAttribute", "ec2:CopySnapshot", "ec2:Describe*"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-disk", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-disk"))
    return role


def _start_import(ec2, role: str, bucket: str, key: str, fmt: str) -> dict:
    """ImportSnapshot, retried only while IAM has not yet made the new role visible to the service."""
    for attempt in range(10):
        try:
            return ec2.import_snapshot(
                Description=f"{CHECK} {fmt}",
                DiskContainer={"Format": fmt, "UserBucket": {"S3Bucket": bucket, "S3Key": key}},
                RoleName=role,
                TagSpecifications=[{"ResourceType": "import-snapshot-task",
                                    "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
            )
        except ClientError as exc:
            err = exc.response["Error"]
            # Until IAM propagates the new role, the service answers InvalidParameter in
            # several wordings; this first use is setup, so any of them is retried.
            if err["Code"] != "InvalidParameter" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _task_detail(ec2, task_id: str) -> dict:
    tasks = ec2.describe_import_snapshot_tasks(ImportTaskIds=[task_id])["ImportSnapshotTasks"]
    assert len(tasks) == 1, f"DescribeImportSnapshotTasks({task_id!r}) returned {len(tasks)} tasks"
    return tasks[0]["SnapshotTaskDetail"]


def _finish_task(ec2, task_id: str) -> None:
    """Cancel a task still running, wait until it is terminal, and delete any snapshot it made."""
    detail = _task_detail(ec2, task_id)
    if detail.get("Status") not in _TERMINAL:
        try:
            ec2.cancel_import_task(ImportTaskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState":
                raise
    deadline = time.monotonic() + 300
    while detail.get("Status") not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"import task {task_id} still {detail.get('Status')!r}")
        time.sleep(2)
        detail = _task_detail(ec2, task_id)
    if detail.get("SnapshotId"):
        _delete_snapshot(ec2, detail["SnapshotId"])


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportSnapshot turns a RAW disk and a fixed VHD of the same bytes into completed EBS
    snapshots: each task reports the uploaded image's size and its format, and each snapshot it
    names is a 1 GiB completed snapshot readable on its own, and once deleted it neither reads nor takes tags.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    data = (b"block-of-check-written-disk-bytes;" * 32)[:1024] * 1024
    assert len(data) == _MIB, f"disk payload is {len(data)} bytes, expected {_MIB}"
    disks = {
        "RAW": ("disk.raw", data),
        "VHD": ("disk.vhd", data + _fixed_vhd_footer(len(data), uuid.uuid4().bytes)),
    }
    for key, body in disks.values():
        s3.put_object(Bucket=bucket, Key=key, Body=body)
    role = _import_role(ctx, iam, bucket)

    tasks = {}
    for fmt, (key, _body) in disks.items():
        started = _start_import(ec2, role, bucket, key, fmt)
        task_id = started["ImportTaskId"]
        ctx.on_cleanup(lambda tid=task_id: _finish_task(ec2, tid))
        assert re.fullmatch(r"import-snap-[0-9a-z]{8,32}", task_id), f"task id shape: {task_id!r}"
        first = started["SnapshotTaskDetail"]
        assert first["Format"] == fmt, f"{fmt} task started with Format {first.get('Format')!r}"
        assert first["UserBucket"] == {"S3Bucket": bucket, "S3Key": key}, (
            f"{fmt} task names source {first.get('UserBucket')!r}, expected {bucket}/{key}"
        )
        assert first["Status"] in ("active", "completed"), (
            f"{fmt} task started in status {first.get('Status')!r}"
        )
        tasks[fmt] = task_id

    left = ctx.time_left()
    budget = 1200.0 if left is None else max(60.0, min(1200.0, left - 240.0))
    deadline = time.monotonic() + budget
    final = {}
    pause = 2.0
    while len(final) < len(tasks):
        for fmt, task_id in tasks.items():
            if fmt not in final:
                detail = _task_detail(ec2, task_id)
                if detail.get("Status") in _TERMINAL:
                    final[fmt] = detail
        if len(final) < len(tasks):
            if time.monotonic() > deadline:
                raise AssertionError(f"imports not terminal after {budget:.0f}s: {sorted(final)!r}")
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)

    for fmt, detail in final.items():
        key, body = disks[fmt]
        assert detail["Status"] == "completed", (
            f"{fmt} import ended {detail.get('Status')!r}: {detail.get('StatusMessage')!r}"
        )
        assert detail["Format"] == fmt, f"{fmt} task reports Format {detail.get('Format')!r}"
        assert detail["DiskImageSize"] == float(len(body)), (
            f"{fmt} task reports DiskImageSize {detail.get('DiskImageSize')!r}, uploaded {len(body)}"
        )
        snapshot_id = detail.get("SnapshotId", "")
        assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"{fmt} SnapshotId {snapshot_id!r}"
        ec2.create_tags(Resources=[snapshot_id], Tags=[{"Key": "sim2real", "Value": CHECK}])
        snaps = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
        assert len(snaps) == 1, f"DescribeSnapshots({fmt}) returned {len(snaps)} snapshots"
        snap = snaps[0]
        assert snap["State"] == "completed", f"{fmt} snapshot state {snap.get('State')!r}"
        assert snap["VolumeSize"] == 1, (
            f"{fmt} snapshot of a {len(data)}-byte disk has VolumeSize {snap.get('VolumeSize')!r} GiB"
        )
        assert snap["OwnerId"] == ctx.account, f"{fmt} snapshot owner is not this account"
        assert snap["Description"] == f"Created by AWS-VMImport service for {tasks[fmt]}", (
            f"{fmt} snapshot description {snap.get('Description')!r}"
        )

    assert final["RAW"]["SnapshotId"] != final["VHD"]["SnapshotId"], "both imports named one snapshot"

    for fmt, detail in final.items():
        snapshot_id = detail["SnapshotId"]
        ec2.delete_snapshot(SnapshotId=snapshot_id)
        err = _read_deleted_snapshot(ec2, snapshot_id)
        assert err["Code"] == "InvalidSnapshot.NotFound", f"read of deleted {fmt} snapshot: {err!r}"
        assert err["Message"] == f"The snapshot '{snapshot_id}' does not exist.", (
            f"read of deleted {fmt} snapshot: {err.get('Message')!r}"
        )
        try:
            ec2.create_tags(Resources=[snapshot_id], Tags=[{"Key": "after-delete", "Value": fmt}])
        except ClientError as exc:
            tag_err = exc.response["Error"]
        else:
            raise AssertionError(f"CreateTags on deleted {fmt} snapshot {snapshot_id} succeeded")
        assert tag_err["Code"] == "InvalidSnapshot.NotFound", (
            f"CreateTags on deleted {fmt} snapshot: {tag_err!r}"
        )


def _read_deleted_snapshot(ec2, snapshot_id: str) -> dict:
    """The error a DescribeSnapshots read of a deleted snapshot raises, polled while it still lists."""
    deadline = time.monotonic() + 60
    while True:
        try:
            listed = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
        except ClientError as exc:
            return exc.response["Error"]
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted snapshot still described after 60s: {listed!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
