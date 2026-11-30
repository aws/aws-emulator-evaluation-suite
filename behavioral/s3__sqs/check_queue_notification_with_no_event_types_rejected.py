"""queue-notification-with-no-event-types-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-notification-with-no-event-types-rejected"
GROUP = "event-notifications"
SERVICES = ["s3", "sqs"]

_KEY = "inbound/order-1187.json"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {out!r}")


def _gone_ok(undo, *codes: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listing = s3.list_objects_v2(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for item in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys_delivered(sqs, url: str, ctx) -> set:
    """Object keys named by ObjectCreated records on the queue, polled until ``_KEY`` shows."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(120.0, (left or 120.0) / 3))
    keys: set = set()
    while _KEY not in keys:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        ):
            for rec in json.loads(msg["Body"]).get("Records", []):
                if rec.get("eventName", "").startswith("ObjectCreated:"):
                    keys.add(rec["s3"]["object"]["key"])
        if _KEY not in keys and time.monotonic() > deadline:
            raise AssertionError(f"no ObjectCreated record for {_KEY!r} arrived; saw keys {sorted(keys)!r}")
    return keys


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A queue notification naming no event type is refused and leaves the bucket's working
    queue configuration in place, which still delivers the configured event.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ways-to-add-notification-config-to-bucket.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-qne-")
    queue = ctx.unique_name("sim2real-qne-")

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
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

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    working = {"Id": "orders-created", "QueueArn": queue_arn, "Events": ["s3:ObjectCreated:Put"]}
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [working]}
    )

    refused = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={"QueueConfigurations": [
            working, {"Id": "orders-unscoped", "QueueArn": queue_arn, "Events": []},
        ]},
    ))
    assert refused == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"a queue configuration with no event types answered {refused!r}"

    kept = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    assert [(c["Id"], c["QueueArn"], c["Events"]) for c in kept] == [
        ("orders-created", queue_arn, ["s3:ObjectCreated:Put"])
    ], f"after the refusal the queue configurations read {kept!r}"

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"order": 1187}')
    delivered = _keys_delivered(sqs, url, ctx)
    assert _KEY in delivered, f"delivered keys were {sorted(delivered)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
