"""refarch-s3ev-eventbridge-configuration-round-trips-as-empty-map."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-eventbridge-configuration-round-trips-as-empty-map"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sns', 'sqs']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Enabling EventBridge adds a key whose value is a valueless empty-map marker, not None or a
    populated map, and disturbs neither a coexisting queue nor topic target; disabling it removes
    the key entirely while both targets survive.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    topic = _make_topic(ctx, bucket)
    queue_entry = {
        "Id": "SampleQueueNotification", "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
        "QueueArn": queue["arn"],
    }
    topic_entry = {
        "Id": "SampleTopicNotification", "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryB/"}]}},
        "TopicArn": topic,
    }
    both = {"QueueConfigurations": [queue_entry], "TopicConfigurations": [topic_entry]}
    _install(ctx, bucket, both)
    _install(ctx, bucket, {**both, "EventBridgeConfiguration": {}})

    got = _notification(ctx, bucket)
    assert sorted(got) == ["EventBridgeConfiguration", "QueueConfigurations", "TopicConfigurations"], (
        f"the configuration keys are {sorted(got)!r}, expected the EventBridge marker beside both "
        f"the queue and topic targets"
    )
    assert got["EventBridgeConfiguration"] == {}, (
        f"EventBridgeConfiguration reads back as {got['EventBridgeConfiguration']!r}; real AWS "
        f"stores a valueless marker whose presence IS the enabled state, so neither None nor a "
        f"populated map is the same answer"
    )
    assert len(got["QueueConfigurations"]) == 1 and (
        got["QueueConfigurations"][0]["QueueArn"] == queue["arn"]), (
        f"enabling EventBridge disturbed the queue target: {got['QueueConfigurations']!r}"
    )
    assert len(got["TopicConfigurations"]) == 1 and (
        got["TopicConfigurations"][0]["TopicArn"] == topic), (
        f"enabling EventBridge disturbed the topic target: {got['TopicConfigurations']!r}"
    )

    # Disabling it is the ABSENCE of the key, not a false value, and both other families survive.
    _install(ctx, bucket, both)
    after = _notification(ctx, bucket)
    assert "EventBridgeConfiguration" not in after, (
        f"after a put omitting the marker it is still reported as "
        f"{after.get('EventBridgeConfiguration')!r} — disabling EventBridge is the key being "
        f"absent, and an emulator keeping it as an empty map cannot express 'off'"
    )
    assert sorted(after) == ["QueueConfigurations", "TopicConfigurations"], (
        f"after disabling EventBridge the remaining keys are {sorted(after)!r}, expected the queue "
        f"and topic targets to survive untouched"
    )

def _notification(ctx, bucket: str) -> dict:
    """The notification configuration BODY — the response envelope's metadata is not the claim."""
    resp = ctx.client("s3").get_bucket_notification_configuration(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}

def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-refarch-s3ev-")
    kwargs: dict = {"Bucket": name}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [
        {"Key": "sim2real:managed", "Value": "true"}]})
    return name

def _drop_bucket(ctx, name: str) -> None:
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise

def _make_queue(ctx, bucket: str) -> dict:
    """A queue whose resource policy lets S3 in *bucket* deliver to it, as the stack does."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-refarch-s3ev-q-"),
                           tags={"sim2real:managed": "true"})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": ["sqs:SendMessage", "sqs:GetQueueAttributes", "sqs:GetQueueUrl"],
            "Resource": arn,
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}},
        }],
    })})
    return {"url": url, "arn": arn}

def _make_topic(ctx, bucket: str) -> str:
    """An SNS topic whose policy lets S3 in *bucket* publish to it."""
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-refarch-s3ev-t-"),
                           Tags=[{"Key": "sim2real:managed", "Value": "true"}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=arn))
    sns.set_topic_attributes(TopicArn=arn, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": arn,
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}},
        }],
    }))
    return arn

def _install(ctx, bucket: str, config: dict, *, deadline_s: float = 90.0) -> None:
    """Put the configuration, retrying S3's eventually-consistent destination-policy read.

    S3 validates the destination's resource policy inside PutBucketNotificationConfiguration and
    that read lags: measured failing InvalidArgument ~3 s after the policy was written while the
    destination's own Get already returned the statement, so the destination read is NOT the
    barrier — retrying the put is.
    """
    s3 = ctx.client("s3")
    end = time.monotonic() + deadline_s
    while True:
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument" or time.monotonic() >= end:
                raise
            time.sleep(3.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
