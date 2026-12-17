"""import-snapshot-qcow2-disk-format-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-snapshot-qcow2-disk-format-rejected"
GROUP = "vm-import"
SERVICES = ["ec2"]

_ENDED = ("completed", "deleted")


def _bucket_with_disk(ctx, s3, key: str, body: bytes) -> str:
    bucket = ctx.unique_name("sim2real-qcowrej-").lower()
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
        for item in listing.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _service_role(ctx, iam, bucket: str) -> str:
    """The role VM Import assumes: it reads only the check's own bucket and writes the snapshot."""
    name = ctx.unique_name("sim2real-qcowrej-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "vmie.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:Externalid": "vmimport"}},
        }],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(assume),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["ec2:ModifySnapshotAttribute", "ec2:CopySnapshot", "ec2:Describe*"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="disk-source", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="disk-source"))
    return name


def _import(ec2, role: str, bucket: str, key: str, fmt: str, run_tag: str):
    return ec2.import_snapshot(
        Description=f"{CHECK} {fmt}",
        DiskContainer={"Format": fmt, "UserBucket": {"S3Bucket": bucket, "S3Key": key}},
        RoleName=role,
        TagSpecifications=[{"ResourceType": "import-snapshot-task",
                            "Tags": [{"Key": "sim2real", "Value": run_tag}]}],
    )


def _import_once_role_visible(ec2, role, bucket, key, fmt, run_tag):
    """The control import, retried only while the new role is not yet visible to the service."""
    for attempt in range(10):
        try:
            return _import(ec2, role, bucket, key, fmt, run_tag)
        except ClientError as exc:
            err = exc.response["Error"]
            # Until IAM propagates the new role, the service answers InvalidParameter in
            # several wordings; this first use is setup, so any of them is retried.
            if err["Code"] != "InvalidParameter" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected ImportSnapshot to refuse the request, it returned {result!r}")


def _tasks_tagged(ec2, run_tag: str) -> dict:
    found = {}
    token = None
    while True:
        page = ec2.describe_import_snapshot_tasks(
            Filters=[{"Name": "tag:sim2real", "Values": [run_tag]}],
            **({"NextToken": token} if token else {}),
        )
        for task in page["ImportSnapshotTasks"]:
            found[task["ImportTaskId"]] = task["SnapshotTaskDetail"]
        token = page.get("NextToken")
        if not token:
            return found


def _end_task(ec2, task_id: str) -> None:
    """Cancel the control import if it is running, wait until it ends, drop any snapshot it made."""
    detail = ec2.describe_import_snapshot_tasks(ImportTaskIds=[task_id])["ImportSnapshotTasks"][0][
        "SnapshotTaskDetail"]
    if detail.get("Status") not in _ENDED:
        try:
            ec2.cancel_import_task(ImportTaskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IncorrectState":
                raise
    deadline = time.monotonic() + 300
    while detail.get("Status") not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"import task {task_id} still {detail.get('Status')!r}")
        time.sleep(2)
        detail = ec2.describe_import_snapshot_tasks(ImportTaskIds=[task_id])[
            "ImportSnapshotTasks"][0]["SnapshotTaskDetail"]
    if detail.get("SnapshotId"):
        try:
            ec2.delete_snapshot(SnapshotId=detail["SnapshotId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
                raise


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportSnapshot takes VHD, VMDK and RAW disks only: a QCOW2 format is refused at once with
    InvalidParameter and starts no task, while the same disk named RAW starts an import.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/vmimport-import-snapshot.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    key = "volume.img"
    bucket = _bucket_with_disk(ctx, s3, key, (b"qcow2-refusal-disk-bytes" * 64)[:512] * 2048)
    role = _service_role(ctx, iam, bucket)
    run_tag = ctx.unique_name("sim2real-qcowrej-run-")

    control = _import_once_role_visible(ec2, role, bucket, key, "RAW", run_tag)
    control_id = control["ImportTaskId"]
    ctx.on_cleanup(lambda: _end_task(ec2, control_id))
    assert re.fullmatch(r"import-snap-[0-9a-z]{8,32}", control_id), f"control task id {control_id!r}"
    assert control["SnapshotTaskDetail"]["Format"] == "RAW", (
        f"control task Format {control['SnapshotTaskDetail'].get('Format')!r}"
    )

    code, message = _refusal(lambda: _import(ec2, role, bucket, key, "QCOW2", run_tag))
    assert (code, message) == (
        "InvalidParameter", "Parameter disk-image-format (QCOW2) has an invalid format."
    ), f"QCOW2 import answered {code!r}: {message!r}"

    deadline = time.monotonic() + 90
    tagged = _tasks_tagged(ec2, run_tag)
    while control_id not in tagged:
        if time.monotonic() > deadline:
            raise AssertionError(f"control task never listed under its tag: {sorted(tagged)!r}")
        time.sleep(2)
        tagged = _tasks_tagged(ec2, run_tag)
    assert set(tagged) == {control_id}, (
        f"tasks under this run's tag are {sorted(tagged)!r}; only the RAW control should exist"
    )
    assert tagged[control_id]["Format"] == "RAW", f"listed control Format {tagged[control_id]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
