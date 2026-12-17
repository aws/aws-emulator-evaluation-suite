"""archived-source-object-fails-transfer-phase."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-source-object-fails-transfer-phase"
GROUP = "execution-outcome"
SERVICES = ["datasync"]

_READABLE = b"standard storage class object that DataSync can read\n"
_ARCHIVED = b"object parked in an archive storage class\n"
_ENDED = ("SUCCESS", "ERROR")
_RUN_CAP_S = 900.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, reserve_s: float) -> float:
    """How long one execution may be polled: the cap, cut to what the run has left."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(_RUN_CAP_S, left - reserve_s))


def _finished(ds, arn: str, budget_s: float) -> dict:
    """Describe ``arn`` until it reaches SUCCESS or ERROR; raises when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = ds.describe_task_execution(TaskExecutionArn=arn)
        if seen["Status"] in _ENDED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _halt(ds, arn: str) -> None:
    """Cleanup: cancel an execution that has not ended and wait until it has."""
    if ds.describe_task_execution(TaskExecutionArn=arn)["Status"] not in _ENDED:
        try:
            ds.cancel_task_execution(TaskExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    _finished(ds, arn, 30.0)


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object in the check's own bucket so the bucket itself can go."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _held(s3, bucket: str, prefix: str) -> dict:
    """Key (relative to ``prefix``) to body for every copied object under ``prefix``."""
    out = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            rel = obj["Key"][len(prefix):]
            # Folder markers and DataSync's own .aws-datasync/ bookkeeping are not copied data.
            if rel.endswith("/") or rel.startswith(".aws-datasync/"):
                continue
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            out[rel] = body
    return out


def _location(ds, bucket: str, subdir: str, role_arn: str) -> str:
    """CreateLocationS3 tests access as the role, so a new role is retried until IAM propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}", Subdirectory=subdir,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("CreateLocationS3 never accepted the role")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A source object in S3 Glacier Flexible Retrieval cannot be read: the execution ends ERROR in its
    transfer phase with the readable object copied and the archived one not; excluding it succeeds.

    Reference: https://aws.amazon.com/datasync/faqs/
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")
    bucket = ctx.unique_name("sim2real-behav-dsarc-").lower()
    role = ctx.unique_name("sim2real-behav-dsarc-role-")

    made = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **made)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="src/readable.txt", Body=_READABLE)
    s3.put_object(Bucket=bucket, Key="src/archived.txt", Body=_ARCHIVED, StorageClass="GLACIER")
    stored = s3.head_object(Bucket=bucket, Key="src/archived.txt").get("StorageClass")
    assert stored == "GLACIER", f"the archived source object is stored as {stored!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}",
         "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}/*",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                    "s3:PutObjectTagging", "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="bucket-rw", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="bucket-rw"),
                             "NoSuchEntity"))

    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole answered a role ARN not naming the new role in this account")
    arn_head = rf"arn:[^:]+:datasync:{re.escape(ctx.region)}:{ctx.account}"
    src = _location(ds, bucket, "/src/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=src)))
    dst = _location(ds, bucket, "/dst/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=dst)))
    for loc in (src, dst):
        assert re.fullmatch(rf"{arn_head}:location/loc-[0-9a-z]{{17}}", loc), (
            "CreateLocationS3 answered a location ARN off the documented shape")
    assert src != dst, "both locations drew the same ARN"
    task = ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst,
                          Name=ctx.unique_name("sim2real-behav-dsarc-task-"),
                          Options={"VerifyMode": "ONLY_FILES_TRANSFERRED", "LogLevel": "OFF"},
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=task)))
    assert re.fullmatch(rf"{arn_head}:task/task-[0-9a-f]{{17}}", task), (
        "CreateTask answered a task ARN off the documented shape")
    exec_shape = rf"{re.escape(task)}/execution/exec-[0-9a-f]{{17}}"

    failed_arn = ds.start_task_execution(TaskArn=task)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=failed_arn: _halt(ds, arn))
    assert re.fullmatch(exec_shape, failed_arn), "the first execution ARN is not under its task"
    failed = _finished(ds, failed_arn, _wait_s(ctx, 300.0))
    outcome = failed["Result"]
    assert failed["Status"] == "ERROR", f"the run over an archived object ended {failed['Status']!r}"
    phases = (outcome.get("PrepareStatus"), outcome.get("TransferStatus"), outcome.get("VerifyStatus"))
    assert phases == ("SUCCESS", "ERROR", "SUCCESS"), (
        f"(prepare, transfer, verify) phases ended {phases!r}: {outcome!r}")
    reason = (outcome.get("ErrorCode"), outcome.get("ErrorDetail"))
    assert reason == (
        "CompleteWithErrorNoLogsWithNoVerificationError",
        "Transfer and verification completed. There were some errors in your task execution. "
        "To see a list of affected files in CloudWatch logs, provide a log group when creating "
        "or editing a task.",
    ), f"the failed run reported {reason!r}"
    assert failed["FilesTransferred"] == 1, (
        f"the failed run moved {failed['FilesTransferred']!r} files, expected only the readable one")
    landed = _held(s3, bucket, "dst/")
    assert landed == {"readable.txt": _READABLE}, (
        f"after the failed run the destination holds {sorted(landed)!r}, expected only readable.txt")

    excluded = [{"FilterType": "SIMPLE_PATTERN", "Value": "/archived.txt"}]
    clean_arn = ds.start_task_execution(TaskArn=task, Excludes=excluded)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=clean_arn: _halt(ds, arn))
    assert re.fullmatch(exec_shape, clean_arn), "the second execution ARN is not under its task"
    assert clean_arn != failed_arn, "the second execution reused the first execution's ARN"
    clean = _finished(ds, clean_arn, _wait_s(ctx, 60.0))
    assert clean["Status"] == "SUCCESS", f"the run without the archived object ended {clean['Status']!r}: {clean.get('Result')!r}"
    assert clean["Result"].get("TransferStatus") == "SUCCESS", f"its transfer phase ended {clean['Result']!r}"
    assert "ErrorCode" not in clean["Result"], f"the successful run still reports an error: {clean['Result']!r}"

    final = _held(s3, bucket, "dst/")
    assert final == {"readable.txt": _READABLE}, f"the destination holds {sorted(final)!r}"

    statuses = {}
    for page in ds.get_paginator("list_task_executions").paginate(TaskArn=task):
        for row in page["TaskExecutions"]:
            statuses[row["TaskExecutionArn"]] = row["Status"]
    assert statuses == {failed_arn: "ERROR", clean_arn: "SUCCESS"}, f"the task lists {list(statuses.values())!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
