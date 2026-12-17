"""object-created-event-outside-a-removed-only-topic-configuration-reaches-no-subscriber."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-created-event-outside-a-removed-only-topic-configuration-reaches-no-subscriber"
GROUP = "event-filtering"
SERVICES = ["s3", "sns", "sqs"]

_KEY = "outbound/manifest-12.json"
_BODY = b'{"lines": 12}'


def _undo(fn, *gone_codes):
    """A cleanup callable: run ``fn``; only the named not-found codes count as already gone."""

    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-rmonly-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=item["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _topic(ctx, sns, bucket):
    """A standard topic that only this bucket, in this account, may publish to."""
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-rmonly-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "SNS:Publish",
                "Resource": arn,
                "Condition": {
                    "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                },
            }
        ],
    }
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps(policy))
    return arn


def _queue(ctx, sqs, topic_arn, label):
    """A queue that accepts deliveries from the one topic; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-rmonly-{label}-")[:80],
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _undo(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, sns, topic_arn, queue_arn, raw):
    sub = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true" if raw else "false"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return sub


def _s3_records(body, raw):
    """The S3 event records a delivered body carries; an S3 test event carries none."""
    doc = json.loads(body)
    if not raw:
        doc = json.loads(doc["Message"])
    return doc.get("Records", [])


def _await_record(ctx, sqs, url, raw, key, cap_s=120.0):
    """Receive until a record for ``key`` arrives; returns (that message body, the record)."""
    left = ctx.time_left()
    limit = time.monotonic() + (cap_s if left is None else max(1.0, min(cap_s, left - 5.0)))
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            for record in _s3_records(msg["Body"], raw):
                if record["s3"]["object"]["key"] == key:
                    return msg["Body"], record
        if time.monotonic() >= limit:
            raise AssertionError(f"no event for {key!r} reached the queue within {cap_s:.0f}s")


def _drain(sqs, url, raw):
    """Every S3 record the queue holds right now, deleting what it reads."""
    seen = []
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        seen.extend(_s3_records(msg["Body"], raw))
    return seen


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A topic configuration for s3:ObjectRemoved:* sends no PutObject event to any subscriber of the
    topic, while the DeleteObject of the same key reaches every subscriber.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html
    """
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    bucket = _bucket(ctx, s3)
    topic_arn = _topic(ctx, sns, bucket)
    raw_url, raw_arn = _queue(ctx, sqs, topic_arn, "raw")
    wrapped_url, wrapped_arn = _queue(ctx, sqs, topic_arn, "env")
    _subscribe(ctx, sns, topic_arn, raw_arn, raw=True)
    _subscribe(ctx, sns, topic_arn, wrapped_arn, raw=False)

    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "TopicConfigurations": [
                {"Id": "removals", "TopicArn": topic_arn, "Events": ["s3:ObjectRemoved:*"]}
            ]
        },
    )
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
    s3.delete_object(Bucket=bucket, Key=_KEY)
    sent_at = time.monotonic()

    # The removal event arriving on both subscriptions proves the chain delivers and measures its
    # latency; the hold below, scaled to that latency, is what bounds the absence.
    _, raw_record = _await_record(ctx, sqs, raw_url, True, _KEY)
    _, wrapped_record = _await_record(ctx, sqs, wrapped_url, False, _KEY)
    latency_s = time.monotonic() - sent_at
    for label, record in (("raw", raw_record), ("enveloped", wrapped_record)):
        assert record["eventName"] == "ObjectRemoved:Delete", (
            f"the first event on the {label} subscription for the key is {record['eventName']!r}"
        )
    assert raw_record == wrapped_record, "the two subscribers received different removal records"

    # Hold both queues open for three times the measured delivery latency (at least 10 s): nothing
    # further for the key may arrive on either.
    late = []
    hold_until = time.monotonic() + max(10.0, 3.0 * latency_s)
    while time.monotonic() < hold_until:
        for url, raw in ((raw_url, True), (wrapped_url, False)):
            records = _drain(sqs, url, raw)
            late.extend(r["eventName"] for r in records if r["s3"]["object"]["key"] == _KEY)
    assert late == [], f"events outside the configured type reached a subscriber: {late!r}"

    # The queues' own counters agree: nothing waits and nothing is in flight on either.
    for label, url in (("raw", raw_url), ("enveloped", wrapped_url)):
        counts = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        assert counts == {
            "ApproximateNumberOfMessages": "0",
            "ApproximateNumberOfMessagesNotVisible": "0",
        }, f"the {label} queue still holds messages after the hold: {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
