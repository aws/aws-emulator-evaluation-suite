"""object-created-event-fans-out-to-every-topic-subscriber."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-created-event-fans-out-to-every-topic-subscriber"
GROUP = "fan-out"
SERVICES = ["s3", "sns", "sqs"]

_KEY = "inbound/batch-0007.csv"
_BODY = b"sku,qty\nA-1,3\nB-2,5\n"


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
    name = ctx.unique_name("sim2real-xsvc-fan-").lower()[:63]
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
        Name=ctx.unique_name("sim2real-xsvc-fan-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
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
        QueueName=ctx.unique_name(f"sim2real-xsvc-fan-{label}-")[:80],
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


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """One PutObject on a bucket notifying an SNS topic reaches every SQS subscriber of the topic with
    the same S3 record, raw on the raw-delivery subscription and inside the envelope on the other.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery.html
    """
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    bucket = _bucket(ctx, s3)
    topic_arn = _topic(ctx, sns, bucket)
    raw_url, raw_arn = _queue(ctx, sqs, topic_arn, "raw")
    wrapped_url, wrapped_arn = _queue(ctx, sqs, topic_arn, "env")
    raw_sub = _subscribe(ctx, sns, topic_arn, raw_arn, raw=True)
    wrapped_sub = _subscribe(ctx, sns, topic_arn, wrapped_arn, raw=False)

    listed = {}
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        for sub in page["Subscriptions"]:
            listed[sub["SubscriptionArn"]] = sub["Endpoint"]
    assert listed == {raw_sub: raw_arn, wrapped_sub: wrapped_arn}, (
        f"the topic lists {len(listed)} subscription(s), not exactly the two queue subscriptions"
    )

    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "TopicConfigurations": [
                {"Id": "fan-out", "TopicArn": topic_arn, "Events": ["s3:ObjectCreated:*"]}
            ]
        },
    )
    etag = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)["ETag"].strip('"')

    raw_body, raw_record = _await_record(ctx, sqs, raw_url, True, _KEY)
    wrapped_body, wrapped_record = _await_record(ctx, sqs, wrapped_url, False, _KEY)

    assert raw_record == wrapped_record, (
        "the two subscribers received different S3 records for one PutObject: "
        f"{raw_record!r} vs {wrapped_record!r}"
    )
    assert raw_record["eventSource"] == "aws:s3", f"eventSource {raw_record['eventSource']!r}"
    assert raw_record["eventName"] == "ObjectCreated:Put", f"eventName {raw_record['eventName']!r}"
    assert raw_record["s3"]["bucket"]["name"] == bucket, "the record names another bucket"
    obj = raw_record["s3"]["object"]
    assert (obj["size"], obj["eTag"]) == (len(_BODY), etag), (
        f"the record's size and eTag {(obj['size'], obj['eTag'])!r} do not match the stored object"
    )
    assert "Type" not in json.loads(raw_body), "raw delivery still wrapped the event in an envelope"

    envelope = json.loads(wrapped_body)
    assert envelope["Type"] == "Notification", f"envelope Type {envelope['Type']!r}"
    assert envelope["TopicArn"] == topic_arn, "the envelope names another topic"
    assert envelope["Subject"] == "Amazon S3 Notification", (
        f"envelope Subject {envelope.get('Subject')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
