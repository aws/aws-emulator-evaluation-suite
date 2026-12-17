"""cancelled-image-export-leaves-nothing-under-its-prefix."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-image-export-leaves-nothing-under-its-prefix"
GROUP = "ami-export"
SERVICES = ["ec2", "s3"]

_BLOCK = 524288  # the EBS direct API writes whole 512 KiB blocks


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


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Abort unfinished uploads, delete every object, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3, bucket: str) -> None:
    args = {"Bucket": bucket}
    # us-east-1 is S3's default location and refuses an explicit LocationConstraint naming it.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _blocks_listed(ebs, snap_id: str) -> bool:
    """The EBS direct API lists a newly completed snapshot's blocks a little after EC2 does."""
    try:
        return len(ebs.list_snapshot_blocks(SnapshotId=snap_id)["Blocks"]) == 1
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return False


def _ami_with_data(ctx, ec2, ebs, name: str, description: str) -> str:
    """An HVM AMI over a 1 GiB snapshot holding one written block."""
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    snap_id = ebs.start_snapshot(VolumeSize=1, Tags=tag_list, Description=f"sim2real {name}")["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap_id: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap_id), f"StartSnapshot returned {snap_id!r}"
    data = hashlib.sha256(name.encode()).digest() * (_BLOCK // 32)
    ebs.put_snapshot_block(
        SnapshotId=snap_id, BlockIndex=0, BlockData=data, DataLength=len(data),
        Checksum=base64.b64encode(hashlib.sha256(data).digest()).decode(),
        ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snap_id, ChangedBlocksCount=1)
    _until(lambda: ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]["State"],
           lambda s: s == "completed", "snapshot completed", _cap(ctx, 300.0))
    _until(lambda: _blocks_listed(ebs, snap_id), bool, "snapshot blocks readable", _cap(ctx, 120.0))
    image_id = ec2.register_image(
        Name=name, Description=description, Architecture="x86_64", RootDeviceName="/dev/xvda",
        VirtualizationType="hvm", EnaSupport=True,
        BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap_id}}],
        TagSpecifications=[{"ResourceType": "image", "Tags": tag_list}],
    )["ImageId"]
    ctx.on_cleanup(_teardown(lambda i=image_id: ec2.deregister_image(ImageId=i), "InvalidAMIID.NotFound",
                             "InvalidAMIID.Unavailable"))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned {image_id!r}"
    _until(lambda: ec2.describe_images(ImageIds=[image_id])["Images"][0]["State"],
           lambda s: s == "available", "image available", _cap(ctx, 300.0))
    return image_id


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _export_role(ctx, iam, role: str, bucket: str) -> None:
    """A VM Import/Export service role that may write only into ``bucket``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vmie.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:Externalid": "vmimport"}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = arn.split(":")[1]
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetBucketLocation", "s3:GetBucketAcl", "s3:ListBucket", "s3:GetObject",
                    "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["ec2:DescribeImages", "ec2:DescribeSnapshots", "ec2:CopySnapshot",
                    "ec2:ModifySnapshotAttribute", "ec2:DeleteSnapshot", "ec2:CreateTags"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="image-export", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="image-export"),
                             "NoSuchEntity"))


def _export(ec2, role: str, **kwargs) -> dict:
    """ExportImage, retried only while the new role is not yet usable by the service."""
    unusable = f"The service role {role} provided does not exist or does not have sufficient permissions."
    for attempt in range(8):
        try:
            return ec2.export_image(RoleName=role, **kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("InvalidParameter", unusable) or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _task(ec2, task_id: str) -> dict:
    return ec2.describe_export_image_tasks(ExportImageTaskIds=[task_id])["ExportImageTasks"][0]


def _cancel_and_settle(ctx, ec2, task_id: str) -> None:
    """Cancel the export unless it already ended, then wait for its terminal status."""
    if _task(ec2, task_id).get("Status") not in ("deleted", "completed"):
        ec2.cancel_export_task(ExportTaskId=task_id)
    _until(lambda: _task(ec2, task_id).get("Status"), lambda s: s in ("deleted", "completed"),
           "export terminal", _cap(ctx, 600.0), 3.0)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
                  for o in page.get("Contents", []))


def _open_uploads(s3, bucket: str, prefix: str) -> list[str]:
    return [u["Key"] for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix)
            for u in page.get("Uploads", [])]


def _start(ctx, ec2, role: str, image_id: str, bucket: str, prefix: str) -> str:
    """Start a RAW export of ``image_id`` under ``prefix`` and register its cancel."""
    started = _export(ec2, role, ImageId=image_id, DiskImageFormat="RAW",
                      S3ExportLocation={"S3Bucket": bucket, "S3Prefix": prefix},
                      TagSpecifications=[{"ResourceType": "export-image-task",
                                          "Tags": [{"Key": "sim2real", "Value": CHECK}]}])
    task_id = started["ExportImageTaskId"]
    ctx.on_cleanup(_teardown(lambda t=task_id: _cancel_and_settle(ctx, ec2, t),
                             "InvalidExportTaskID.NotFound"))
    assert re.fullmatch(r"export-ami-[0-9a-z]{8,32}", task_id), f"ExportImage returned id {task_id!r}"
    assert started["Status"] in ("active", "completed", "deleting", "deleted"), (
        f"a new export reported status {started['Status']!r}"
    )
    assert started["S3ExportLocation"] == {"S3Bucket": bucket, "S3Prefix": prefix}, (
        f"export location echoed as {started['S3ExportLocation']!r}"
    )
    return task_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An active image export first writes a write-verification object at the bucket root; once it
    is cancelled it ends as deleted with no object or open upload under its S3 prefix, while that
    root object stays.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmexport-cancel.html
    """
    ec2 = ctx.client("ec2")
    ebs = ctx.client("ebs")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-export-")
    bucket = name.lower().replace("_", "-")[:63]
    prefix = "exports/"
    probe_key = "vmimportexport_write_verification.txt"
    _make_bucket(ctx, s3, bucket)
    image_id = _ami_with_data(ctx, ec2, ebs, name, f"export source {name}")
    _export_role(ctx, iam, name, bucket)

    task_id = _start(ctx, ec2, name, image_id, bucket, prefix)
    # The export's first write into the bucket, before the cancel, shows it writes there at all.
    _until(lambda: (_task(ec2, task_id).get("Status"), _keys_under(s3, bucket, "")),
           lambda st: st[0] != "active" or st[1] != [], "the export's first write", _cap(ctx, 600.0), 2.0)
    status = _task(ec2, task_id).get("Status")
    assert status == "active", f"the export left the active state before it wrote: {status!r}"
    assert _keys_under(s3, bucket, "") == [probe_key], (
        f"the active export wrote {_keys_under(s3, bucket, '')!r}"
    )

    ec2.cancel_export_task(ExportTaskId=task_id)
    final = _until(lambda: _task(ec2, task_id), lambda t: t.get("Status") in ("deleted", "completed"),
                   "cancelled export terminal", _cap(ctx, 600.0), 2.0)
    assert final["Status"] == "deleted", f"the cancelled export ended {final['Status']!r}"
    assert final["ImageId"] == image_id, f"the cancelled task names image {final['ImageId']!r}"

    under = _keys_under(s3, bucket, prefix)
    assert under == [], f"{len(under)} object(s) remain under the cancelled export's prefix: {under!r}"
    uploads = _open_uploads(s3, bucket, prefix)
    assert uploads == [], f"{len(uploads)} multipart upload(s) remain open under the cancelled export's prefix"
    assert _keys_under(s3, bucket, "") == [probe_key], (
        f"after the cancel the bucket holds {_keys_under(s3, bucket, '')!r}"
    )

    again = ec2.cancel_export_task(ExportTaskId=task_id)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, f"a repeat cancel answered {again!r}"
    assert _task(ec2, task_id)["Status"] == "deleted", "a repeat cancel changed the task's status"

    unknown = "export-ami-0123456789abcdef0"
    code, msg = _error(lambda: ec2.cancel_export_task(ExportTaskId=unknown))
    assert code == "InvalidExportTaskID.NotFound", f"cancelling an unknown export gave code {code!r}"
    assert msg == f"The export-image-task ID '{unknown}' does not exist", f"and message {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
