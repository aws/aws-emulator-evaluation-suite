"""cancel-rejected-once-execution-has-ended."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-rejected-once-execution-has-ended"
GROUP = "execution-control"
SERVICES = ["datasync"]

_PAYLOAD = b"cancelled run leaves the next run to finish the copy\n"
_TERMINAL = ("SUCCESS", "ERROR")
_RUN_WAIT_S = 600


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled(ds, exec_arn: str, budget_s: float, cap_s: float | None = None) -> dict:
    """Describe the execution until its status is terminal; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        desc = ds.describe_task_execution(TaskExecutionArn=exec_arn)
        if desc["Status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"execution still {desc['Status']!r} after {budget_s:.0f}s: the run budget "
                    "ended first; not graded"
                )
            raise AssertionError(f"execution still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _stop(ds, exec_arn: str) -> None:
    """Cleanup: cancel the execution unless it already ended, then wait for it to settle."""
    if ds.describe_task_execution(TaskExecutionArn=exec_arn)["Status"] not in _TERMINAL:
        try:
            ds.cancel_task_execution(TaskExecutionArn=exec_arn)
        except ClientError as exc:
            # It ended between the read and the cancel.
            if not exc.response["Error"]["Message"].startswith("Sync task cannot be cancelled"):
                raise
    _settled(ds, exec_arn, 45)


def _s3_location(ds, bucket: str, subdir: str, role_arn: str) -> str:
    """Create an S3 location, retrying while the new role is not yet assumable by the service."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ds.create_location_s3(
                S3BucketArn=f"arn:aws:s3:::{bucket}",
                Subdirectory=subdir,
                S3Config={"BucketAccessRoleArn": role_arn},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["LocationArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """A cancelled execution ends in ERROR and a second cancel of it is refused, while a new run
    of the same task still copies the object to the destination byte for byte.

    Reference: https://docs.aws.amazon.com/datasync/latest/apireference/API_CancelTaskExecution.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ds = ctx.client("datasync")
    bucket = ctx.unique_name("sim2real-behav-dsc-")
    role = ctx.unique_name("sim2real-behav-dsc-role-")
    key = "inbound/report.txt"

    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key)))
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="outbound/report.txt")))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datasync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}",
         "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{bucket}/*",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                    "s3:PutObjectTagging", "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="copy", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="copy"),
                             "NoSuchEntity"))

    src = _s3_location(ds, bucket, "/inbound/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=src)))
    dst = _s3_location(ds, bucket, "/outbound/", role_arn)
    ctx.on_cleanup(_teardown(lambda: ds.delete_location(LocationArn=dst)))

    task_arn = ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst,
                              Name=ctx.unique_name("sim2real-behav-dsc-task-"),
                              Options={"LogLevel": "OFF", "VerifyMode": "ONLY_FILES_TRANSFERRED"},
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["TaskArn"]
    ctx.on_cleanup(_teardown(lambda: ds.delete_task(TaskArn=task_arn)))

    first = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    # A task cannot be deleted while its execution runs: stop it before that delete.
    ctx.on_cleanup(lambda arn=first: _stop(ds, arn))
    ds.cancel_task_execution(TaskExecutionArn=first)
    ended = _settled(ds, first, _budget_s(ctx, _RUN_WAIT_S, 60), _RUN_WAIT_S)
    assert ended["Status"] == "ERROR", f"cancelled execution ended {ended['Status']!r}"
    result = ended.get("Result", {})
    assert result.get("ErrorCode") == "InvalidOpOnCancelledTask", f"cancelled execution result {result!r}"

    # The refusal names the execution's internal state, not the ERROR the describe reports.
    got = _refusal(lambda: ds.cancel_task_execution(TaskExecutionArn=first))
    assert got == ("InvalidRequestException",
                   "Sync task cannot be cancelled in its current status: COMPLETED."), (
        f"second cancel answered {got!r}")
    again = ds.describe_task_execution(TaskExecutionArn=first)
    assert again["Status"] == "ERROR", f"refused cancel moved the execution to {again['Status']!r}"

    second = ds.start_task_execution(TaskArn=task_arn)["TaskExecutionArn"]
    ctx.on_cleanup(lambda arn=second: _stop(ds, arn))
    done = _settled(ds, second, _budget_s(ctx, _RUN_WAIT_S, 60), _RUN_WAIT_S)
    assert done["Status"] == "SUCCESS", f"second execution ended {done['Status']!r}: {done.get('Result')!r}"
    assert done["FilesTransferred"] == 1, f"second run transferred {done['FilesTransferred']!r} files"

    body = s3.get_object(Bucket=bucket, Key="outbound/report.txt")["Body"].read()
    assert body == _PAYLOAD, f"destination object holds {body!r}, expected {_PAYLOAD!r}"

    listed = {e["TaskExecutionArn"]: e["Status"]
              for e in ds.list_task_executions(TaskArn=task_arn)["TaskExecutions"]}
    assert listed == {first: "ERROR", second: "SUCCESS"}, f"task executions listed {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
