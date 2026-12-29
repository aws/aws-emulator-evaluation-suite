"""describe-export-tasks-status-filter-selects-only-the-current-status."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-export-tasks-status-filter-selects-only-the-current-status"
GROUP = "export-tasks"
SERVICES = ["logs"]

_STATUSES = ("CANCELLED", "COMPLETED", "FAILED", "PENDING", "PENDING_CANCEL", "RUNNING")
_TERMINAL = ("CANCELLED", "COMPLETED", "FAILED")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _grant_logs_writes(region: str, account: str, bucket: str) -> str:
    """Bucket policy letting this account's log groups in this Region export into the bucket."""
    service = {"Service": f"logs.{region}.amazonaws.com"}
    scope = {
        "StringEquals": {"aws:SourceAccount": account},
        "ArnLike": {"aws:SourceArn": f"arn:aws:logs:{region}:{account}:log-group:*"},
    }
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "LogsReadsAcl", "Effect": "Allow", "Principal": service,
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": scope},
            {"Sid": "LogsWritesObjects", "Effect": "Allow", "Principal": service,
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*",
             "Condition": {"StringEquals": {**scope["StringEquals"],
                                            "s3:x-amz-acl": "bucket-owner-full-control"},
                           "ArnLike": scope["ArnLike"]}},
        ],
    })


def _start_export(ctx, logs, **request) -> str:
    """CreateExportTask, waiting out another caller's active task (one per account and Region)."""
    delay = 2.0
    for attempt in range(10):
        try:
            task_id = logs.create_export_task(**request)["taskId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 9:
                raise
        else:
            assert isinstance(task_id, str) and 1 <= len(task_id) <= 512, (
                f"CreateExportTask taskId {task_id!r} is not a 1-512 character string"
            )
            return task_id
        time.sleep(min(delay, _budget(ctx, 30.0)))
        delay = min(delay * 2, 30.0)
    raise AssertionError("CreateExportTask was not attempted")


def _status_of(logs, task_id: str) -> str:
    tasks = logs.describe_export_tasks(taskId=task_id)["exportTasks"]
    assert len(tasks) == 1, f"DescribeExportTasks(taskId) returned {len(tasks)} tasks: {tasks!r}"
    return tasks[0]["status"]["code"]


def _wait_terminal(ctx, logs, task_id: str, cap: float) -> str:
    deadline = time.monotonic() + _budget(ctx, cap)
    code = _status_of(logs, task_id)
    while code not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"export task still {code!r} when the wait ran out")
        time.sleep(2.0)
        code = _status_of(logs, task_id)
    return code


def _settle(ctx, logs, task_id: str) -> None:
    """Cancel the task if it is still active, then wait until it is terminal."""
    if _status_of(logs, task_id) not in _TERMINAL:
        try:
            logs.cancel_export_task(taskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidOperationException":
                raise
    _wait_terminal(ctx, logs, task_id, 240.0)


def _listed_under(ctx, logs, status: str, task_id: str):
    """Pages statusCode=status to its last page: (own task seen, codes of every listed task)."""
    seen, codes, token = False, set(), None
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        kwargs = {"statusCode": status, "limit": 50}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_export_tasks(**kwargs)
        for task in page["exportTasks"]:
            codes.add(task["status"]["code"])
            seen = seen or task["taskId"] == task_id
        token = page.get("nextToken")
        if not token:
            return seen, codes
        if time.monotonic() > deadline:
            raise AssertionError(f"listing statusCode={status} did not finish paging in time")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """DescribeExportTasks' statusCode filter returns a finished export only under its current
    status, COMPLETED, alone or beside its taskId, and under no other status value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    group = ctx.unique_name("sim2real-exportfilter-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="probe")
    first = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="probe",
        logEvents=[{"timestamp": first + i, "message": f"filter-line-{i}"} for i in range(3)],
    )

    bucket = ctx.unique_name("sim2real-exportfilter-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_grant_logs_writes(ctx.region, ctx.account, bucket))

    task_id = _start_export(ctx, logs, logGroupName=group, destination=bucket,
                            destinationPrefix="filtered", **{"from": first - 1000},
                            to=first + 60000)
    ctx.on_cleanup(lambda t=task_id: _settle(ctx, logs, t))

    final = _wait_terminal(ctx, logs, task_id, 600.0)
    assert final == "COMPLETED", f"export task ended {final!r}, expected 'COMPLETED'"

    for status in _STATUSES:
        got = logs.describe_export_tasks(taskId=task_id, statusCode=status)["exportTasks"]
        ids = [t["taskId"] == task_id for t in got]
        if status == "COMPLETED":
            assert ids == [True], (
                f"taskId with statusCode=COMPLETED returned {len(got)} task(s), own={ids!r}"
            )
            assert got[0]["status"]["code"] == "COMPLETED", f"listed status {got[0]['status']!r}"
            assert got[0]["logGroupName"] == group, f"listed group {got[0]['logGroupName']!r}"
        else:
            assert got == [], f"taskId with statusCode={status} returned {got!r}, expected []"

    seen, codes = _listed_under(ctx, logs, "COMPLETED", task_id)
    assert seen, "statusCode=COMPLETED alone did not list the completed task on any page"
    assert codes == {"COMPLETED"}, f"statusCode=COMPLETED listed tasks with codes {sorted(codes)!r}"

    seen, codes = _listed_under(ctx, logs, "RUNNING", task_id)
    assert not seen, "statusCode=RUNNING listed the completed task"
    assert codes <= {"RUNNING"}, f"statusCode=RUNNING listed tasks with codes {sorted(codes)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
