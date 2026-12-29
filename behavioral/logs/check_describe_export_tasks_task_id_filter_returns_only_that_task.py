"""describe-export-tasks-task-id-filter-returns-only-that-task."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-export-tasks-task-id-filter-returns-only-that-task"
GROUP = "export"
SERVICES = ["logs"]

# Each export of a one-event group finishes in well under this; two run back to back.
_EXPORT_BUDGET_S = 600
_TASK_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LIVE = {"PENDING", "RUNNING", "PENDING_CANCEL"}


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


def _status(logs, task_id: str) -> str:
    return logs.describe_export_tasks(taskId=task_id)["exportTasks"][0]["status"]["code"]


def _settle(ctx, logs, task_id: str) -> str:
    """Poll the task until it leaves PENDING/RUNNING; return its terminal status code."""
    left = ctx.time_left()
    cap = _EXPORT_BUDGET_S if left is None else max(5.0, min(_EXPORT_BUDGET_S, left - 150))
    deadline, pause = time.monotonic() + cap, 2.0
    while True:
        code = _status(logs, task_id)
        if code not in _LIVE:
            return code
        if time.monotonic() > deadline:
            raise AssertionError(f"export task still {code!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _stop_export(ctx, logs, task_id: str):
    """Cancel the task if it is still live, then wait until it is terminal."""

    def stop() -> None:
        if _status(logs, task_id) in ("PENDING", "RUNNING"):
            logs.cancel_export_task(taskId=task_id)
        _settle(ctx, logs, task_id)

    return stop


def _start_export(logs, **request) -> str:
    """CreateExportTask, waiting out another task that still holds the one active export slot."""
    pause = 2.0
    for attempt in range(8):
        try:
            return logs.create_export_task(**request)["taskId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    raise AssertionError("unreachable")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control",
      "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """DescribeExportTasks with taskId returns exactly that task among the account's exports, an id
    no export carries returns an empty list, and a statusCode filter beside taskId narrows further.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html
    """
    logs, s3 = ctx.client("logs"), ctx.client("s3")
    stem = ctx.unique_name("sim2real-det-").lower()
    bucket = f"{stem}-exports"
    extra = {}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    principal = {"Service": f"logs.{ctx.region}.amazonaws.com"}
    scope = {"StringEquals": {"aws:SourceAccount": ctx.account},
             "ArnLike": {"aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "s3:GetBucketAcl",
         "Resource": f"arn:aws:s3:::{bucket}", "Condition": scope},
        {"Effect": "Allow", "Principal": principal, "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/*",
         "Condition": {**scope, "StringEquals": {**scope["StringEquals"],
                                                 "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}))

    group, stream = f"/sim2real/{stem}", "events"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": now_ms, "message": f"export line {stem}"}])

    tasks = {}
    for label in ("first", "second"):
        task_id = _start_export(
            logs, taskName=f"{stem}-{label}", logGroupName=group, fromTime=now_ms - 60_000,
            to=now_ms + 60_000, destination=bucket, destinationPrefix=label)
        ctx.on_cleanup(_stop_export(ctx, logs, task_id))
        assert _TASK_ID.fullmatch(task_id), f"export task id {task_id!r} is not a UUID"
        final = _settle(ctx, logs, task_id)
        assert final == "COMPLETED", f"the {label} export ended {final!r}"
        tasks[label] = task_id

    for label, task_id in tasks.items():
        listed = logs.describe_export_tasks(taskId=task_id)["exportTasks"]
        seen = [(t["taskId"] == task_id, t["taskName"], t["destinationPrefix"]) for t in listed]
        assert seen == [(True, f"{stem}-{label}", label)], (
            f"taskId filter for the {label} task returned {seen!r}")

    unknown = logs.describe_export_tasks(taskId=str(uuid.uuid4()))["exportTasks"]
    assert unknown == [], f"a taskId no export carries returned {len(unknown)} task(s)"

    first = tasks["first"]
    combined = {
        code: [t["taskId"] == first for t in logs.describe_export_tasks(
            taskId=first, statusCode=code)["exportTasks"]]
        for code in ("COMPLETED", "CANCELLED")
    }
    assert combined == {"COMPLETED": [True], "CANCELLED": []}, (
        f"taskId with a statusCode filter matched {combined!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
