"""create-export-task-from-delivery-class-log-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-export-task-from-delivery-class-log-group-rejected"
GROUP = "export-tasks"
SERVICES = ["logs"]

_DONE = ("CANCELLED", "COMPLETED", "FAILED")


def _guarded(undo, *absent: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _until(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (ceiling if left is None else max(5.0, min(ceiling, left - 60.0)))


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _export_grant(ctx, bucket: str) -> str:
    """Lets this account's log groups in this Region read the bucket ACL and write objects."""
    who = {"Service": f"logs.{ctx.region}.amazonaws.com"}
    where = {"StringEquals": {"aws:SourceAccount": ctx.account},
             "ArnLike": {"aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}}
    put_where = {"StringEquals": {**where["StringEquals"],
                                  "s3:x-amz-acl": "bucket-owner-full-control"},
                 "ArnLike": where["ArnLike"]}
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": who, "Action": "s3:GetBucketAcl",
         "Resource": f"arn:aws:s3:::{bucket}", "Condition": where},
        {"Effect": "Allow", "Principal": who, "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/*", "Condition": put_where},
    ]})


def _export(ctx, logs, request: dict) -> str:
    """CreateExportTask, backing off while another export holds the account's one active slot."""
    pause = 2.0
    for attempt in range(10):
        try:
            task_id = logs.create_export_task(**request)["taskId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
            continue
        assert isinstance(task_id, str) and 1 <= len(task_id) <= 512, f"taskId {task_id!r}"
        return task_id
    raise AssertionError("CreateExportTask never answered")


def _status(logs, task_id: str) -> str:
    rows = logs.describe_export_tasks(taskId=task_id)["exportTasks"]
    assert len(rows) == 1, f"DescribeExportTasks(taskId) gave {rows!r}"
    return rows[0]["status"]["code"]


def _finished(ctx, logs, task_id: str, ceiling: float) -> str:
    deadline = _until(ctx, ceiling)
    code = _status(logs, task_id)
    while code not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"export task still {code!r} at the deadline")
        time.sleep(2.0)
        code = _status(logs, task_id)
    return code


def _stop(ctx, logs, task_id: str) -> None:
    if _status(logs, task_id) not in _DONE:
        try:
            logs.cancel_export_task(taskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidOperationException":
                raise
    _finished(ctx, logs, task_id, 240.0)


def _groups_with_tasks(ctx, logs) -> set[str]:
    """Every log group named by an export task in this Region, paged to the last token."""
    names, token = set(), None
    deadline = _until(ctx, 120.0)
    while True:
        page = logs.describe_export_tasks(limit=50, **({"nextToken": token} if token else {}))
        names.update(t.get("logGroupName", "") for t in page["exportTasks"])
        token = page.get("nextToken")
        if not token:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("DescribeExportTasks still paging at the deadline")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """CreateExportTask refuses a log group of the DELIVERY class and records no task for it,
    while the same request on a STANDARD log group exports to the same bucket and completes.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch_Logs_Log_Classes.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-dlvexport-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_export_grant(ctx, bucket))

    groups = {}
    for kind in ("DELIVERY", "STANDARD"):
        name = ctx.unique_name(f"sim2real-dlvexport-{kind.lower()}-")
        logs.create_log_group(logGroupName=name, logGroupClass=kind, tags={"sim2real": CHECK})
        ctx.on_cleanup(_guarded(lambda g=name: logs.delete_log_group(logGroupName=g),
                                "ResourceNotFoundException"))
        groups[kind] = name
    logs.create_log_stream(logGroupName=groups["STANDARD"], logStreamName="s1")
    now = int(time.time() * 1000)
    logs.put_log_events(logGroupName=groups["STANDARD"], logStreamName="s1",
                        logEvents=[{"timestamp": now, "message": "class-control"}])
    window = {"destination": bucket, "destinationPrefix": "byclass",
              "from": now - 3_600_000, "to": now + 60_000}

    try:
        accepted = logs.create_export_task(logGroupName=groups["DELIVERY"], **window)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(lambda: _stop(ctx, logs, accepted["taskId"]))
        raise AssertionError(f"DELIVERY-class export was accepted: {accepted!r}")
    assert code == "ValidationException", f"DELIVERY-class export refused with {code!r}"
    assert message == "This operation is only supported on the Standard log class.", (
        f"DELIVERY-class export message {message!r}"
    )

    task_id = _export(ctx, logs, {"logGroupName": groups["STANDARD"], **window})
    ctx.on_cleanup(lambda: _stop(ctx, logs, task_id))
    final = _finished(ctx, logs, task_id, 600.0)
    assert final == "COMPLETED", f"STANDARD-class export ended {final!r}"

    listed = _groups_with_tasks(ctx, logs)
    assert groups["STANDARD"] in listed, "the STANDARD group's export task is not listed"
    assert groups["DELIVERY"] not in listed, "a task was recorded for the DELIVERY-class group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
