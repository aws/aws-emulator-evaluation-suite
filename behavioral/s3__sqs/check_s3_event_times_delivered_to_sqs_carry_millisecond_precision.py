"""s3-event-times-delivered-to-sqs-carry-millisecond-precision."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-event-times-delivered-to-sqs-carry-millisecond-precision"
GROUP = "data-format"
SERVICES = ['s3', 'sqs']

_MILLIS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")

@tags("axis:happy-path", "cap:c2", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ObjectCreated record that S3 delivers to an SQS queue carries an eventTime that is
    ISO-8601 with exactly three fractional digits, as in 1970-01-01T00:00:00.000Z."""
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-evt-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    q = _queue(ctx, sqs, "sim2real-evt-")
    _allow_service(sqs, q, "s3.amazonaws.com", f"arn:aws:s3:::{bucket}")
    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration={
        "QueueConfigurations": [{"QueueArn": q["arn"], "Events": ["s3:ObjectCreated:*"]}]})
    s3.put_object(Bucket=bucket, Key="obj.txt", Body=b"payload")

    bodies: list[dict] = []
    deadline = time.monotonic() + _budget_s(ctx, 60)
    while time.monotonic() < deadline and not any("Records" in b for b in bodies):
        bodies += [json.loads(m["Body"]) for m in _drain(sqs, q["url"], window_s=3)]
    records = [r for b in bodies for r in b.get("Records", [])]
    assert records, f"expected an ObjectCreated record, the queue held {bodies!r}"
    assert _MILLIS.match(records[0]["eventTime"]), (
        f"eventTime is {records[0]['eventTime']!r}; expected millisecond precision like 1970-01-01T00:00:00.000Z")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, prefix: str, attrs: dict | None = None, fifo: bool = False) -> dict:
    """Create a queue (teardown registered) and return its name, url and arn."""
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attributes = dict(attrs or {})
    if fifo:
        attributes["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real-check": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"name": name, "url": url, "arn": arn}


def _allow_service(sqs, queue: dict, principal: str, source_arn: str | None = None) -> None:
    """Queue policy letting ``principal`` SendMessage, optionally pinned to ``source_arn``."""
    stmt = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sqs:SendMessage",
            "Resource": queue["arn"]}
    if source_arn:
        stmt["Condition"] = {"ArnEquals": {"aws:SourceArn": source_arn}}
    sqs.set_queue_attributes(QueueUrl=queue["url"], Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [stmt]})})


def _drain(sqs, url: str, *, window_s: float, **kw) -> list[dict]:
    """Every message received from ``url`` within ``window_s`` seconds (each one deleted)."""
    got: list[dict] = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   **kw).get("Messages", [])
        for m in msgs:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
