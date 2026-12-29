"""describe-export-tasks-cancelled-task-listed-only-under-cancelled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-export-tasks-cancelled-task-listed-only-under-cancelled"
GROUP = "export-tasks"
SERVICES = ["logs"]

_ENDED = ("CANCELLED", "COMPLETED", "FAILED")
_STATUSES = ("CANCELLED", "COMPLETED", "FAILED", "PENDING", "PENDING_CANCEL", "RUNNING")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 60.0))


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket_policy(region: str, account: str, bucket: str) -> str:
    principal = {"Service": f"logs.{region}.amazonaws.com"}
    arn_like = {"aws:SourceArn": f"arn:aws:logs:{region}:{account}:log-group:*"}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}, "ArnLike": arn_like}},
            {"Effect": "Allow", "Principal": principal, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account,
                                            "s3:x-amz-acl": "bucket-owner-full-control"},
                           "ArnLike": arn_like}},
        ],
    })


def _begin_export(logs, request) -> str:
    """The account holds one active export task per Region; back off while another is active."""
    wait = 2.0
    for attempt in range(1, 11):
        try:
            task_id = logs.create_export_task(**request)["taskId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LimitExceededException" or attempt == 10:
                raise
        else:
            assert isinstance(task_id, str) and 1 <= len(task_id) <= 512, (
                f"CreateExportTask taskId {task_id!r} is not a 1-512 character string"
            )
            return task_id
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError("CreateExportTask never ran")


def _state(logs, task_id: str) -> str:
    rows = logs.describe_export_tasks(taskId=task_id)["exportTasks"]
    assert len(rows) == 1, f"taskId lookup returned {len(rows)} rows: {rows!r}"
    return rows[0]["status"]["code"]


def _ended(ctx, logs, task_id: str, ceiling: float) -> str:
    deadline = time.monotonic() + _window(ctx, ceiling)
    state = _state(logs, task_id)
    while state not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"export task still {state!r} at the deadline")
        time.sleep(2.0)
        state = _state(logs, task_id)
    return state


def _finish(ctx, logs, task_id: str) -> None:
    if _state(logs, task_id) not in _ENDED:
        try:
            logs.cancel_export_task(taskId=task_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidOperationException":
                raise
    _ended(ctx, logs, task_id, 240.0)


def _pages_hold(ctx, logs, status: str, task_id: str):
    """Walks statusCode=status to its last page: (whether the task appears, the codes seen)."""
    found, seen_codes, token = False, set(), None
    deadline = time.monotonic() + _window(ctx, 120.0)
    while True:
        args = {"statusCode": status}
        if token:
            args["nextToken"] = token
        page = logs.describe_export_tasks(**args)
        for row in page["exportTasks"]:
            seen_codes.add(row["status"]["code"])
            found = found or row["taskId"] == task_id
        token = page.get("nextToken")
        if not token:
            return found, seen_codes
        if time.monotonic() > deadline:
            raise AssertionError(f"statusCode={status} listing still paging at the deadline")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """An export task whose cancel is accepted ends CANCELLED, one that finished first refuses the
    cancel and ends COMPLETED; DescribeExportTasks lists it only under the status it ended in.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CancelExportTask.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    group = ctx.unique_name("sim2real-exportcancel-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="s1")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="s1",
                        logEvents=[{"timestamp": stamp, "message": "cancel-probe"}])

    bucket = ctx.unique_name("sim2real-exportcancel-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_bucket_policy(ctx.region, ctx.account, bucket))

    task_id = _begin_export(logs, {"logGroupName": group, "destination": bucket,
                                   "destinationPrefix": "cancelled", "from": stamp - 1000,
                                   "to": stamp + 60000})
    ctx.on_cleanup(lambda t=task_id: _finish(ctx, logs, t))
    # The export may finish before the cancel arrives; only an active task accepts it.
    expected = "CANCELLED"
    try:
        logs.cancel_export_task(taskId=task_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
        assert code == "InvalidOperationException", f"CancelExportTask answered {code!r}"
        assert message == "The specified export task has already finished", (
            f"CancelExportTask on a finished task said {message!r}"
        )
        expected = "COMPLETED"

    final = _ended(ctx, logs, task_id, 300.0)
    assert final == expected, f"export task ended {final!r}, expected {expected!r}"

    for status in _STATUSES:
        rows = logs.describe_export_tasks(taskId=task_id, statusCode=status)["exportTasks"]
        listed = [(r["taskId"] == task_id, r["status"]["code"]) for r in rows]
        want = [(True, final)] if status == final else []
        assert listed == want, f"taskId with statusCode={status} listed {rows!r}"

    found, codes = _pages_hold(ctx, logs, final, task_id)
    assert found, f"statusCode={final} alone did not list the task on any page"
    assert codes == {final}, f"statusCode={final} listed codes {sorted(codes)!r}"

    other = "COMPLETED" if final == "CANCELLED" else "CANCELLED"
    found, codes = _pages_hold(ctx, logs, other, task_id)
    assert not found, f"statusCode={other} listed the task that ended {final}"
    assert codes <= {other}, f"statusCode={other} listed codes {sorted(codes)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
