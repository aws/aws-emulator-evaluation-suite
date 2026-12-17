"""import-snapshot-raw-disk-completes-with-task-detail-and-snapshot."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-raw-disk-completes-with-task-detail-and-snapshot"
GROUP = "vm-import"
SERVICES = ["ec2"]

_KEY = "disks/data.raw"
_DISK_BYTES = 1024 * 1024
_GIB = 1024 ** 3
_TERMINAL = ("completed", "deleted")


def _shaped(value: str, prefix: str, alphabet: str) -> str:
    """The id, once it is the prefix followed only by characters of the alphabet."""
    assert re.fullmatch(rf"{prefix}[{alphabet}]+", value or ""), (
        f"expected an id of the form {prefix}[{alphabet}]+, got one of {len(value or '')} "
        f"characters starting {(value or '')[:len(prefix)]!r}"
    )
    return value


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, cap_s: float):
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + cap
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _disk_image() -> bytes:
    """A raw disk of whole 512-byte sectors, each stamped with its own index."""
    sectors = []
    for i in range(_DISK_BYTES // 512):
        stamp = f"sector-{i:06d};".encode()
        sectors.append((stamp * (512 // len(stamp) + 1))[:512])
    return b"".join(sectors)


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, name: str, bucket: str) -> None:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vmie.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:Externalid": "vmimport"}},
    }]}
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["ec2:ModifySnapshotAttribute", "ec2:CopySnapshot",
                                       "ec2:RegisterImage", "ec2:Describe*"],
         "Resource": "*"},
    ]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="disk-import", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="disk-import"), "NoSuchEntity"))


def _start_import(ec2, request: dict) -> dict:
    """ImportSnapshot, retried while VM Import/Export cannot yet assume the new role.

    A role still propagating is refused as InvalidParameter, worded either as a missing role or
    as credentials that cannot be validated.
    """
    delay = 2.0
    for attempt in range(10):
        try:
            return ec2.import_snapshot(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameter" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(20.0, delay * 2)
    raise AssertionError("unreachable")


def _task(ec2, task_id: str) -> dict:
    return ec2.describe_import_snapshot_tasks(ImportTaskIds=[task_id])["ImportSnapshotTasks"][0]


def _settle_task(ctx, ec2, task_id: str) -> None:
    """Cancel an unfinished import, wait for a terminal state, then delete what it produced."""
    detail = _task(ec2, task_id)["SnapshotTaskDetail"]
    if detail["Status"] not in _TERMINAL:
        _teardown(lambda: ec2.cancel_import_task(ImportTaskId=task_id),
                  "InvalidConversionTaskId")()
    done = _until(ctx, lambda: _task(ec2, task_id)["SnapshotTaskDetail"],
                  lambda d: d["Status"] in _TERMINAL, f"import {task_id} to end", cap_s=400.0)
    snapshot_id = done.get("SnapshotId")
    if snapshot_id:
        _teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id),
                  "InvalidSnapshot.NotFound")()


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportSnapshot of a RAW disk in S3 reports its format, bucket and description, completes
    with the disk's size, and yields a completed snapshot sized up to the whole GiB.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rawimport-")
    bucket = name.lower()

    # us-east-1 is S3's default Region and refuses a LocationConstraint naming itself.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    disk = _disk_image()
    s3.put_object(Bucket=bucket, Key=_KEY, Body=disk)
    _service_role(ctx, iam, name, bucket)

    started = _start_import(ec2, {
        "Description": f"{name} import",
        "DiskContainer": {"Description": f"{name} disk", "Format": "RAW",
                          "UserBucket": {"S3Bucket": bucket, "S3Key": _KEY}},
        "RoleName": name,
        "TagSpecifications": [{"ResourceType": "import-snapshot-task",
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    })
    task_id = _shaped(started["ImportTaskId"], "import-snap-", "0-9a-z")
    ctx.on_cleanup(lambda: _settle_task(ctx, ec2, task_id))
    first = started["SnapshotTaskDetail"]
    assert (started["Description"], first["Format"], first["UserBucket"],
            first["Status"]) == (f"{name} import", "RAW", {"S3Bucket": bucket, "S3Key": _KEY},
                                 "active"), (
        f"the new import should echo its description, format and bucket and be active: {started!r}"
    )

    done = _until(ctx, lambda: _task(ec2, task_id)["SnapshotTaskDetail"],
                  lambda d: d["Status"] in _TERMINAL, f"import {task_id} to end", cap_s=1500.0)
    assert done["Status"] == "completed", f"the RAW import ended as {done!r}"
    snapshot_id = _shaped(done["SnapshotId"], "snap-", "0-9a-f")
    ec2.create_tags(Resources=[snapshot_id], Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert (done["Format"], done["UserBucket"], done["DiskImageSize"]) == (
        "RAW", {"S3Bucket": bucket, "S3Key": _KEY}, float(len(disk))), (
        f"the completed task should report the RAW format, its bucket and a disk of "
        f"{len(disk)} bytes: {done!r}"
    )

    snap = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]
    whole_gib = -(-len(disk) // _GIB)
    assert (snap["State"], snap["VolumeSize"], snap["OwnerId"]) == (
        "completed", whole_gib, ctx.account), (
        f"the imported snapshot should be completed, {whole_gib} GiB and owned by this account: "
        f"state {snap['State']!r}, size {snap['VolumeSize']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
