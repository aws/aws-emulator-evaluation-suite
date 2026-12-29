"""describe-export-tasks-unfiltered-lists-newest-task-first."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-export-tasks-unfiltered-lists-newest-task-first"
GROUP = "export-tasks"
SERVICES = ["logs"]

_TERMINAL = {"COMPLETED", "CANCELLED", "FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _wait_terminal(ctx, logs, task_id: str) -> dict:
    """Poll the one task until it reaches a terminal status; one export runs per account at a time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(5.0, min(600.0, (left - 120) / 3)))
    delay = 1.0
    while True:
        tasks = logs.describe_export_tasks(taskId=task_id)["exportTasks"]
        if len(tasks) == 1 and tasks[0]["status"]["code"] in _TERMINAL:
            return tasks[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"export task never reached a terminal status: {tasks!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _listing_order(ctx, logs, own: list[str], **filters) -> list[str]:
    """Page DescribeExportTasks until every own task id was seen; their ids in listing order,
    after asserting the own tasks' listed creation times never increase."""
    seen: list[str] = []
    created_at: list = []
    token = None
    while (ctx.time_left() or 900.0) > 30:
        page = logs.describe_export_tasks(**filters, **({"nextToken": token} if token else {}))
        for t in page["exportTasks"]:
            if t["taskId"] in own:
                seen.append(t["taskId"])
                created_at.append(t.get("executionInfo", {}).get("creationTime"))
        token = page.get("nextToken")
        if set(seen) == set(own) or not token:
            break
    assert sorted(seen) == sorted(own), (
        f"the listing with filters {filters!r} returned {len(seen)} of the {len(own)} own tasks")
    assert all(isinstance(c, int) for c in created_at), (
        f"the listing with filters {filters!r} lacks a creation time: {created_at!r}")
    assert created_at == sorted(created_at, reverse=True), (
        f"the listing with filters {filters!r} gave creation times {created_at!r}, not newest first")
    return seen


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control", "resource:account-singleton:logs-export-task")
def run(ctx) -> None:
    """DescribeExportTasks with no task id lists export tasks newest first: three tasks created one
    after another come back in reverse creation order, unfiltered and filtered by status alike.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeExportTasks.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/S3ExportTasks.html
    """
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-export-order-").lower()
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    service = {"Service": f"logs.{ctx.region}.amazonaws.com"}
    own_account = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": service, "Action": "s3:GetBucketAcl",
         "Resource": f"arn:{partition}:s3:::{bucket}", "Condition": own_account},
        {"Effect": "Allow", "Principal": service, "Action": "s3:PutObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/*", "Condition": own_account},
    ]}))

    group = ctx.unique_name("sim2real-export-order-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="src")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="src",
                        logEvents=[{"timestamp": now_ms, "message": "export order probe"}])

    created: list[str] = []
    names: dict[str, str] = {}
    # Name order (a, b, c) differs from creation order and from its reverse.
    for n, suffix in enumerate(("b", "c", "a")):
        name = f"{group}-task-{suffix}"
        task_id = logs.create_export_task(
            taskName=name, logGroupName=group, destination=bucket,
            destinationPrefix=f"run-{n}", **{"from": now_ms - 3_600_000}, to=now_ms + 60_000,
        )["taskId"]
        assert isinstance(task_id, str) and 0 < len(task_id) <= 512, "malformed export task id"
        final = _wait_terminal(ctx, logs, task_id)
        assert final["status"]["code"] == "COMPLETED", (
            f"export task {n} ended {final['status']!r}")
        assert final["taskName"] == name, f"task {n} lists name {final['taskName']!r}"
        created.append(task_id)
        names[task_id] = name

    newest_first = list(reversed(created))
    unfiltered = _listing_order(ctx, logs, created)
    assert unfiltered == newest_first, (
        f"unfiltered listing ordered the tasks {[names[t] for t in unfiltered]!r}, "
        f"expected {[names[t] for t in newest_first]!r}")
    completed = _listing_order(ctx, logs, created, statusCode="COMPLETED")
    assert completed == newest_first, (
        f"COMPLETED listing ordered the tasks {[names[t] for t in completed]!r}, "
        f"expected {[names[t] for t in newest_first]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
