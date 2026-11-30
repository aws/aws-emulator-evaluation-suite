"""notification-queue-destination-given-a-queue-url-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-queue-destination-given-a-queue-url-rejected"
GROUP = "notifications"
SERVICES = ["s3", "sqs"]

_EVENTS = ["s3:ObjectCreated:Put"]
_UNVALIDATED = ("InvalidArgument", "Unable to validate the following destination configurations")
_UNPARSED = ("InvalidArgument", "The ARN could not be parsed")


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _only_gone(fn, *codes: str) -> None:
    """Run a delete; return quietly only on the resource's own not-found codes."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _clear_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and then the bucket."""
    try:
        pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for obj in page.get("Contents") or []:
            _only_gone(lambda k=obj["Key"]: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey")
    _only_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _rejection(fn) -> tuple:
    """(code, message) S3 refuses ``fn`` with; a success raises, quoting the response."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the notification configuration was accepted: {resp!r}")


def _install(ctx, s3, bucket: str, config: dict) -> None:
    """Put ``config``, retrying only the destination check while the queue policy propagates."""
    deadline = time.monotonic() + max(20.0, _time_left(ctx) - 60.0)
    delay = 1.0
    while True:
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != _UNVALIDATED or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _queue_arns(s3, bucket: str) -> list:
    conf = s3.get_bucket_notification_configuration(Bucket=bucket)
    return [q["QueueArn"] for q in conf.get("QueueConfigurations") or []]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A queue notification whose destination is the queue's URL rather than its ARN is refused
    and the bucket keeps its configuration; the same configuration naming the queue ARN installs.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ways-to-add-notification-config-to-bucket.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_QueueConfiguration.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-ntfurl-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _clear_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-ntfurl-q-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=queue_url: _only_gone(
        lambda: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    })})

    def config(destination: str, rule_id: str) -> dict:
        return {"QueueConfigurations": [
            {"Id": rule_id, "QueueArn": destination, "Events": _EVENTS}]}

    _install(ctx, s3, bucket, config(queue_arn, "by-arn"))
    assert _queue_arns(s3, bucket) == [queue_arn], (
        f"control: the queue ARN destination should be installed; read back {len(_queue_arns(s3, bucket))} queue(s)"
    )

    got = _rejection(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=config(queue_url, "by-url")))
    assert got == _UNPARSED, f"a queue URL as the destination should be refused as {_UNPARSED!r}; got {got!r}"

    conf = s3.get_bucket_notification_configuration(Bucket=bucket)
    ids = [q["Id"] for q in conf.get("QueueConfigurations") or []]
    assert ids == ["by-arn"], f"the refused configuration replaced the installed one; rule ids now {ids!r}"

    _install(ctx, s3, bucket, config(queue_arn, "by-arn-again"))
    again = [q["Id"] for q in s3.get_bucket_notification_configuration(
        Bucket=bucket).get("QueueConfigurations") or []]
    assert again == ["by-arn-again"], f"the same configuration naming the ARN should install; ids {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
