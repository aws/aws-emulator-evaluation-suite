"""cancel-task-execution-rejects-never-started-execution-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-task-execution-rejects-never-started-execution-id"
GROUP = "execution-control"
SERVICES = ["datasync"]

_BODY = b"one object copied while a cancel aimed at a phantom execution is refused\n"
_HELD_BACK = b"object only an execution without the exclude filter would copy\n"
# Well-formed per the model pattern, but never issued by StartTaskExecution.
_PHANTOM_ID = "exec-0123456789abcdef0"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {answer!r}")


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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CancelTaskExecution refuses a well-formed execution ARN the task never started, leaving the
    running execution to finish its copy, and accepts the cancel of the real execution queued behind
    it, which ends ERROR without copying the object only it would have copied.

    Reference: https://docs.aws.amazon.com/datasync/latest/userguide/run-task.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")
    bucket = ctx.unique_name("sim2real-behav-dscx-").lower()
    role = ctx.unique_name("sim2real-behav-dscx-role-")

    made = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **made)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/item.txt", Body=_BODY)
    s3.put_object(Bucket=bucket, Key="in/extra.txt", Body=_HELD_BACK)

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
    iam.put_role_policy(RoleName=role, PolicyName="copy-rw", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="copy-rw"),
                             "NoSuchEntity"))

    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole answered a role ARN not naming the new role in this account")
    arn_head = rf"arn:[^:]+:datasync:{re.escape(ctx.region)}:{ctx.account}"
    src = _location(ds, bucket, "/in/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=src)))
    dst = _location(ds, bucket, "/out/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=dst)))
    for loc in (src, dst):
        assert re.fullmatch(rf"{arn_head}:location/loc-[0-9a-z]{{17}}", loc), (
            "CreateLocationS3 answered a location ARN off the documented shape")
    assert src != dst, "both locations drew the same ARN"
    task = ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst,
                          Name=ctx.unique_name("sim2real-behav-dscx-task-"),
                          Options={"VerifyMode": "ONLY_FILES_TRANSFERRED", "LogLevel": "OFF"},
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=task)))
    assert re.fullmatch(rf"{arn_head}:task/task-[0-9a-f]{{17}}", task), (
        "CreateTask answered a task ARN off the documented shape")
    exec_shape = rf"{re.escape(task)}/execution/exec-[0-9a-f]{{17}}"

    held_back = [{"FilterType": "SIMPLE_PATTERN", "Value": "/extra.txt"}]
    kept_arn = ds.start_task_execution(TaskArn=task, Excludes=held_back)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=kept_arn: _halt(ds, arn))
    assert re.fullmatch(exec_shape, kept_arn), "the first execution ARN is not under its task"
    # A task runs one execution at a time, so this one waits behind the first.
    stopped_arn = ds.start_task_execution(TaskArn=task)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=stopped_arn: _halt(ds, arn))
    assert re.fullmatch(exec_shape, stopped_arn), "the second execution ARN is not under its task"
    assert stopped_arn != kept_arn, "the second execution reused the first execution's ARN"
    phantom = f"{task}/execution/{_PHANTOM_ID}"
    assert phantom not in (kept_arn, stopped_arn), "a started execution drew the phantom id"

    missing = ("InvalidRequestException", f"Task execution {_PHANTOM_ID} is not found.")
    got = _refusal(lambda: ds.cancel_task_execution(TaskExecutionArn=phantom))
    assert got == missing, f"cancelling a never-started execution answered {got!r}"
    ds.cancel_task_execution(TaskExecutionArn=stopped_arn)

    kept = _finished(ds, kept_arn, _wait_s(ctx, 300.0))
    assert kept["Status"] == "SUCCESS", (
        f"the real execution ended {kept['Status']!r} after the refused cancel: {kept.get('Result')!r}")
    assert kept["FilesTransferred"] == 1, f"the real execution moved {kept['FilesTransferred']!r} files"
    landed = _held(s3, bucket, "out/")
    assert landed == {"item.txt": _BODY}, f"the destination holds {sorted(landed)!r}"

    stopped = _finished(ds, stopped_arn, _wait_s(ctx, 120.0))
    assert stopped["Status"] == "ERROR", (
        f"the cancelled second execution ended {stopped['Status']!r}: {stopped.get('Result')!r}")
    assert stopped.get("FilesTransferred", 0) == 0, (
        f"the cancelled execution moved {stopped['FilesTransferred']!r} files")
    after = _held(s3, bucket, "out/")
    assert after == {"item.txt": _BODY}, (
        f"after the cancelled execution the destination holds {sorted(after)!r}")

    read = _refusal(lambda: ds.describe_task_execution(TaskExecutionArn=phantom))
    assert read == missing, f"describing the never-started execution answered {read!r}"

    statuses = {}
    for page in ds.get_paginator("list_task_executions").paginate(TaskArn=task):
        for row in page["TaskExecutions"]:
            statuses[row["TaskExecutionArn"]] = row["Status"]
    assert statuses == {kept_arn: "SUCCESS", stopped_arn: "ERROR"}, (
        f"the task lists {len(statuses)} executions with statuses {sorted(statuses.values())!r}; "
        f"phantom listed: {phantom in statuses}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
