"""notification-same-event-to-queue-and-topic-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-same-event-to-queue-and-topic-rejected"
GROUP = "notifications"
SERVICES = ["s3"]


def _quietly_gone(undo, *codes):
    """Cleanup for ``undo`` that accepts only the listed not-found codes."""
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return runner


def _drain_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal_of(fn):
    """``(code, message)`` the call is refused with; acceptance raises AssertionError."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the configuration was expected to be refused, got {value!r}")


def _queue_for(ctx, sqs, bucket):
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-ntfq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_quietly_gone(lambda: sqs.delete_queue(QueueUrl=url),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                      "StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _topic_for(ctx, sns, bucket):
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-ntft-"),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_quietly_gone(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "SNS:Publish", "Resource": arn,
        "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                      "StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy",
                             AttributeValue=json.dumps(policy))
    return arn


def _apply(s3, bucket, queue_arn, topic_arn, queue_prefix=None, topic_prefix=None):
    def entry(prefix):
        if prefix is None:
            return {}
        return {"Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": prefix}]}}}

    conf = {"QueueConfigurations": [{"Id": "to-queue", "QueueArn": queue_arn,
                                     "Events": ["s3:ObjectCreated:*"], **entry(queue_prefix)}]}
    if topic_arn is not None:
        conf["TopicConfigurations"] = [{"Id": "to-topic", "TopicArn": topic_arn,
                                        "Events": ["s3:ObjectCreated:*"], **entry(topic_prefix)}]
    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration=conf)


def _shape(s3, bucket):
    cur = s3.get_bucket_notification_configuration(Bucket=bucket)
    return (sorted(c["Id"] for c in cur.get("QueueConfigurations", [])),
            sorted(c["Id"] for c in cur.get("TopicConfigurations", [])))


def _key_delivered(ctx, sqs, url, key):
    """Poll the queue until an S3 record for ``key`` arrives; raise when the budget runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(10.0, min(90.0, left - 30.0)))
    while time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in batch.get("Messages", []):
            records = json.loads(msg["Body"]).get("Records", [])
            if any(r["s3"]["object"]["key"] == key for r in records):
                return records
    raise AssertionError(f"no ObjectCreated record for {key!r} reached the queue in time")


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A queue and a topic on the same event type with no filter are refused and the stored
    configuration is unchanged, while the same pair with disjoint prefixes is accepted and an
    object under the queue's prefix is delivered to the queue.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")
    bucket = ctx.unique_name("sim2real-ntfb-")
    # Destinations first, so their teardown runs after the bucket and its configuration are gone.
    url, queue_arn = _queue_for(ctx, sqs, bucket)
    topic_arn = _topic_for(ctx, sns, bucket)
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_quietly_gone(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _apply(s3, bucket, queue_arn, None)
    assert _shape(s3, bucket) == (["to-queue"], []), f"queue-only config reads {_shape(s3, bucket)!r}"

    got = _refusal_of(lambda: _apply(s3, bucket, queue_arn, topic_arn))
    assert got == ("InvalidArgument", "Configurations overlap. Configurations on the same bucket "
                   "cannot share a common event type."), (
        f"the queue and topic on one event gave {got!r}"
    )
    assert _shape(s3, bucket) == (["to-queue"], []), (
        f"after the refusal the configuration reads {_shape(s3, bucket)!r}"
    )

    _apply(s3, bucket, queue_arn, topic_arn, queue_prefix="inbox/", topic_prefix="outbox/")
    assert _shape(s3, bucket) == (["to-queue"], ["to-topic"]), (
        f"disjoint prefixes stored {_shape(s3, bucket)!r}"
    )

    key = "inbox/arrival.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"routed to the queue")
    records = _key_delivered(ctx, sqs, url, key)
    mine = [r for r in records if r["s3"]["object"]["key"] == key]
    assert mine[0]["s3"]["configurationId"] == "to-queue", (
        f"the record names configuration {mine[0]['s3'].get('configurationId')!r}"
    )
    assert mine[0]["eventName"] == "ObjectCreated:Put", f"event {mine[0]['eventName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
