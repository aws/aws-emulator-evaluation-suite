"""s3-notification-to-aws-managed-key-queue-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-notification-to-aws-managed-key-queue-rejected"
GROUP = "notification-config"
SERVICES = ["s3", "sqs"]

_X = ("InvalidArgument", "Unable to validate the following destination configurations")


def expect_error(fn, code, message):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected the call to be rejected with {(code, message)!r}, but it SUCCEEDED: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketNotificationConfiguration naming a queue encrypted with the AWS managed key
    alias/aws/sqs fails destination validation with InvalidArgument and leaves no configuration; a
    plain queue with the same policy validates."""
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mk-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    managed = _queue(ctx, sqs, "sim2real-mk-aws-", {"KmsMasterKeyId": "alias/aws/sqs"})
    plain = _queue(ctx, sqs, "sim2real-mk-plain-")
    for q in (managed, plain):
        _allow_service(sqs, q, "s3.amazonaws.com", f"arn:aws:s3:::{bucket}")

    config = lambda q: {"QueueConfigurations": [{"QueueArn": q["arn"], "Events": ["s3:ObjectCreated:*"]}]}
    expect_error(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=config(managed)), *_X)
    left = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    assert left == [], f"the refused configuration was stored: {left!r}"

    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration=config(plain))
    stored = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    assert [c["QueueArn"] for c in stored] == [plain["arn"]], f"the control configuration reads {stored!r}"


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
