"""s3-sns-filter-policy-needs-messagebody-scope-without-attributes."""
from __future__ import annotations

import json
import time
from urllib.parse import unquote_plus

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-sns-filter-policy-needs-messagebody-scope-without-attributes"
GROUP = "notifications"
SERVICES = ["s3", "sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only ``not_found`` codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        targets = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if targets:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": targets})
    s3.delete_bucket(Bucket=bucket)


def _receive_records(sqs, queue_url: str) -> list:
    """Every non-test S3 event record currently waiting on ``queue_url``, deleted as read.

    Delivery is the un-raw SNS envelope, so the S3 event JSON is the string under its own
    ``Message`` field, not the SQS message body itself.
    """
    out = []
    resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        envelope = json.loads(msg["Body"])
        inner = json.loads(envelope["Message"])
        if inner.get("Event") == "s3:TestEvent":
            continue
        for rec in inner.get("Records", []):
            out.append(
                (rec["eventName"], unquote_plus(rec["s3"]["object"]["key"]))
            )
    return out


def _receive_raw(sqs, queue_url: str) -> list:
    """Every message body currently waiting on ``queue_url``, deleted as read."""
    out = []
    resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(json.loads(msg["Body"]))
    return out


def _first_records(observe, *, budget_s: float = 120.0, poll_s: float = 2.0) -> list:
    """The first non-empty result of ``observe()``; raise if the budget passes without one."""
    deadline = time.monotonic() + budget_s
    while True:
        result = observe()
        if result:
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _drain_until(sqs, queue_url: str, is_marker, *, budget_s: float = 90.0) -> list:
    """Every SNS envelope read from ``queue_url`` up to and including the first ``is_marker`` one."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        batch = _receive_raw(sqs, queue_url)
        seen.extend(batch)
        if any(is_marker(m) for m in batch):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the ordered control never reached {queue_url} in {budget_s}s; saw {seen!r}"
            )


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-bkt-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _new_topic(ctx, sns, bucket_arn: str) -> str:
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-t-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "SNS:Publish",
            "Resource": topic_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": bucket_arn}},
        }],
    })
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=policy)
    return topic_arn


def _new_queue(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"))["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url),
            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
        )
    )
    sqs.tag_queue(QueueUrl=queue_url, Tags={"sim2real": CHECK})
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": policy})
    return queue_url, queue_arn


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket's SNS notification carries no SNS message attributes, so a subscription filter
    policy scoped to MessageAttributes never matches it and the subscriber never sees the event,
    while the identical filter scoped to MessageBody matches the JSON payload and delivers it.
    """
    s3, sns, sqs = ctx.client("s3"), ctx.client("sns"), ctx.client("sqs")
    bucket = _new_bucket(ctx, s3)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    topic_arn = _new_topic(ctx, sns, bucket_arn)

    attr_queue_url, attr_queue_arn = _new_queue(ctx, sqs, topic_arn)
    body_queue_url, body_queue_arn = _new_queue(ctx, sqs, topic_arn)

    attr_filter = json.dumps({"eventName": [{"prefix": "ObjectCreated"}]})
    attr_sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=attr_queue_arn,
        Attributes={"FilterPolicy": attr_filter, "FilterPolicyScope": "MessageAttributes"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=attr_sub_arn), "NotFound"))

    body_filter = json.dumps({"Records": {"eventName": [{"prefix": "ObjectCreated:"}]}})
    body_sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=body_queue_arn,
        Attributes={"FilterPolicy": body_filter, "FilterPolicyScope": "MessageBody"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=body_sub_arn), "NotFound"))

    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "TopicConfigurations": [
                {"TopicArn": topic_arn, "Events": ["s3:ObjectCreated:*"]}
            ]
        },
    )

    key = f"{CHECK}/triggering-object.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"sim2real-payload")

    first = _first_records(lambda: _receive_records(sqs, body_queue_url))
    assert ("ObjectCreated:Put", key) in first, (
        f"the MessageBody-scoped subscription should have received ('ObjectCreated:Put', {key!r}); "
        f"got {first!r}"
    )

    # Ordered control: published after the S3 event already fanned out, carrying the attribute
    # the filter asks for. The attribute-scoped queue must receive it, and nothing but it.
    control_note = "direct-control-publish"
    sns.publish(
        TopicArn=topic_arn,
        Message=json.dumps({"note": control_note}),
        MessageAttributes={"eventName": {"DataType": "String", "StringValue": "ObjectCreated:Put"}},
    )

    def _is_control(envelope: dict) -> bool:
        return json.loads(envelope["Message"]) == {"note": control_note}

    received = _drain_until(sqs, attr_queue_url, _is_control)
    strays = [m["Message"] for m in received if not _is_control(m)]
    assert strays == [], (
        f"the MessageAttributes-scoped subscription should never see an S3-originated event "
        f"(S3 sets no SNS message attributes), but before the control it received {strays!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
