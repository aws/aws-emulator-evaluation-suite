"""object-created-notification-to-a-fifo-queue-rejected-while-a-standard-queue-delivers."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-created-notification-to-a-fifo-queue-rejected-while-a-standard-queue-delivers"
GROUP = "notification-destination"
SERVICES = ["s3", "sqs"]

_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_GONE_BUCKET = ("NoSuchBucket",)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {got!r}")


def _queue_for_bucket(ctx, sqs, name: str, bucket_arn: str, fifo: bool) -> tuple[str, str]:
    """A queue whose policy lets S3 deliver from ``bucket_arn`` only; returns (url, arn)."""
    attrs = {"FifoQueue": "true", "ContentBasedDeduplication": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": bucket_arn},
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                },
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _object_keys_delivered(sqs, url: str, budget_s: float) -> list[str]:
    """Receive until an ObjectCreated record arrives or ``budget_s`` runs out; return its keys."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        )
        keys = []
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            body = json.loads(m["Body"])
            for rec in body.get("Records", []):
                if rec["eventName"].startswith("ObjectCreated:"):
                    keys.append(rec["s3"]["object"]["key"])
        if keys:
            return keys
    raise AssertionError(f"no ObjectCreated record reached the standard queue in {budget_s}s")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """S3 refuses a queue notification whose destination is a FIFO queue and keeps the existing
    configuration, while the same configuration naming a standard queue is accepted and delivers.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-s3-bucket-notificationconfig-queueconfig.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-xsvc-fifo-dest-").lower()[:63]
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), *_GONE_BUCKET))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    std_url, std_arn = _queue_for_bucket(
        ctx, sqs, ctx.unique_name("sim2real-xsvc-std-"), bucket_arn, fifo=False
    )
    _, fifo_arn = _queue_for_bucket(
        ctx, sqs, ctx.unique_name("sim2real-xsvc-fifo-") + ".fifo", bucket_arn, fifo=True
    )

    def config(queue_arn: str) -> dict:
        return {
            "QueueConfigurations": [
                {"Id": "created", "QueueArn": queue_arn, "Events": ["s3:ObjectCreated:*"]}
            ]
        }

    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=config(std_arn)
    )
    s3.put_object(Bucket=bucket, Key="before/one.txt", Body=b"one")
    keys = _object_keys_delivered(sqs, std_url, 90)
    assert keys == ["before/one.txt"], f"the standard queue received keys {keys!r}"

    got = _refusal(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=config(fifo_arn)
        )
    )
    assert got == ("InvalidArgument", "FIFO SQS queues are not supported."), (
        f"a FIFO queue destination was answered with {got!r}"
    )

    live = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    assert [(c["Id"], c["QueueArn"]) for c in live] == [("created", std_arn)], (
        "after the refused FIFO configuration the bucket holds "
        f"{len(live)} queue configuration(s), expected only the standard queue's"
    )

    s3.put_object(Bucket=bucket, Key="after/two.txt", Body=b"two")
    keys = _object_keys_delivered(sqs, std_url, 90)
    assert keys == ["after/two.txt"], f"after the refusal the standard queue received {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
