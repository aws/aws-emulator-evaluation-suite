"""empty-notification-configuration-stops-event-delivery."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-notification-configuration-stops-event-delivery"
GROUP = "notifications"
SERVICES = ["s3"]

_SETTLE_BUDGET_S = 900.0
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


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


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; any other failure raises."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _created_keys(sqs, url: str) -> list:
    """Object keys of the ObjectCreated records in one short receive; each message is deleted."""
    keys = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages") or []:
        body = json.loads(msg["Body"])
        for record in body.get("Records") or []:
            if record.get("eventName", "").startswith("ObjectCreated:"):
                keys.append(record["s3"]["object"]["key"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return keys


def _await_key(ctx, sqs, url: str, key: str) -> tuple:
    """(seconds, keys seen) once an ObjectCreated record for ``key`` arrives; fails at the budget."""
    start = time.monotonic()
    budget = max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    seen: list = []
    while time.monotonic() - start < budget:
        seen.extend(_created_keys(sqs, url))
        if key in seen:
            return time.monotonic() - start, seen
        time.sleep(1)
    raise AssertionError(f"no ObjectCreated record for {key!r} in {budget:.0f}s; saw {seen!r}")


def _keys_over(sqs, url: str, window_s: float, until: str | None = None) -> list:
    """Every ObjectCreated key the queue delivers over ``window_s`` seconds, or until ``until``."""
    deadline = time.monotonic() + window_s
    seen: list = []
    while True:
        seen.extend(_created_keys(sqs, url))
        if until in seen or time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _install(ctx, s3, bucket: str, config: dict) -> None:
    """Save ``config``, waiting out the queue policy becoming visible to destination validation."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 120.0))
    delay = 1.0
    while True:
        try:
            s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration=config)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            unvalidated = (err.get("Code") == "InvalidArgument" and "Unable to validate the following "
                           "destination configurations" in err.get("Message", ""))
            if not unvalidated or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _settle(ctx, s3, sqs, url: str, bucket: str, prefix: str, window_s: float, *,
            delivered: bool) -> list:
    """Write ``prefix<n>`` objects, each held a longer window, until one's delivery matches
    ``delivered``. Returns every key the queue delivered meanwhile; fails after 20 writes.
    """
    deadline = time.monotonic() + min(_SETTLE_BUDGET_S, max(60.0, (ctx.time_left() or 0) - 90.0))
    hold_s = window_s
    seen: list = []
    for n in range(20):
        if time.monotonic() + hold_s > deadline:
            break
        key = f"{prefix}{n}.txt"
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())
        got = _keys_over(sqs, url, hold_s, until=key if delivered else None)
        seen.extend(got)
        if (key in got) == delivered:
            return seen
        hold_s = min(60.0, hold_s * 1.5)
    state = "announced" if delivered else "unannounced"
    raise AssertionError(f"no write under {prefix!r} was {state} in time; the queue saw {seen!r}")

@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Saving an empty NotificationConfiguration stops ObjectCreated events reaching a queue that
    received them before, and saving the queue configuration again resumes delivery.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketNotificationConfiguration.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-notifoff-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-notifoff-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                          "StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    })})

    wired = {"QueueConfigurations": [
        {"Id": "created", "QueueArn": arn, "Events": ["s3:ObjectCreated:*"]}]}
    _install(ctx, s3, bucket, wired)
    s3.put_object(Bucket=bucket, Key="inbox/before.txt", Body=b"before")
    latency, _ = _await_key(ctx, sqs, url, "inbox/before.txt")

    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration={})
    cleared = s3.get_bucket_notification_configuration(Bucket=bucket)
    leftover = {k: v for k, v in cleared.items() if k != "ResponseMetadata"}
    assert leftover == {}, f"the emptied configuration still reads {leftover!r}"

    # The emptied configuration takes effect eventually: probe until one write goes unannounced.
    window = max(10.0, 3.0 * latency)
    _settle(ctx, s3, sqs, url, bucket, "inbox/off-", window, delivered=False)
    s3.put_object(Bucket=bucket, Key="inbox/while-off.txt", Body=b"while-off")
    late = _keys_over(sqs, url, window)
    assert "inbox/while-off.txt" not in late, (
        f"with no configuration in effect the queue still received {late!r}")
    head = s3.head_object(Bucket=bucket, Key="inbox/while-off.txt")
    assert head["ContentLength"] == len(b"while-off"), (
        f"the unannounced object reads back {head['ContentLength']} bytes")

    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration=wired)
    resumed = _settle(ctx, s3, sqs, url, bucket, "inbox/on-", window, delivered=True)
    assert "inbox/while-off.txt" not in resumed, (
        f"the object written while notifications were off was announced late: {resumed!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
