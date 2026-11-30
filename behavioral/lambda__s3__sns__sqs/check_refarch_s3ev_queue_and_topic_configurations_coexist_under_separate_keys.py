"""refarch-s3ev-queue-and-topic-configurations-coexist-under-separate-keys."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-queue-and-topic-configurations-coexist-under-separate-keys"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sns', 'sqs']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One put carrying a CategoryA/ queue target and a CategoryB/ topic target stores them under
    separate QueueConfigurations and TopicConfigurations keys, neither absorbing the other.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    topic = _make_topic(ctx, bucket)
    _install(ctx, bucket, {
        "QueueConfigurations": [{
            "Id": "SampleQueueNotification",
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
            "QueueArn": queue["arn"],
        }],
        "TopicConfigurations": [{
            "Id": "SampleSnsNotification",
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryB/"}]}},
            "TopicArn": topic,
        }],
    })

    got = _notification(ctx, bucket)
    assert sorted(got) == ["QueueConfigurations", "TopicConfigurations"], (
        f"the configuration keys are {sorted(got)!r}, expected both "
        f"['QueueConfigurations', 'TopicConfigurations'] — one put installing two destination "
        f"families must not collapse them"
    )
    assert len(got["QueueConfigurations"]) == 1 and len(got["TopicConfigurations"]) == 1, (
        f"the families hold {len(got['QueueConfigurations'])} and "
        f"{len(got['TopicConfigurations'])} entries, expected exactly one each: {got!r}"
    )
    assert got["QueueConfigurations"][0]["QueueArn"] == queue["arn"], (
        f"the queue family points at {got['QueueConfigurations'][0]['QueueArn']!r}, not "
        f"{queue['arn']!r}"
    )
    assert got["TopicConfigurations"][0]["TopicArn"] == topic, (
        f"the topic family points at {got['TopicConfigurations'][0]['TopicArn']!r}, not {topic!r}"
    )
    assert "TopicArn" not in got["QueueConfigurations"][0], (
        f"the queue entry carries a TopicArn ({got['QueueConfigurations'][0]!r}); the two families "
        f"are separate shapes and neither may absorb the other's destination field"
    )
    prefixes = {
        e["Filter"]["Key"]["FilterRules"][0]["Value"]
        for e in (got["QueueConfigurations"] + got["TopicConfigurations"])
    }
    assert prefixes == {"CategoryA/", "CategoryB/"}, (
        f"the two entries filter on {sorted(prefixes)!r}, expected the declared "
        f"['CategoryA/', 'CategoryB/'] — a shared filter would route both categories to both "
        f"destinations"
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
    """A queue whose resource policy lets S3 in *bucket* deliver to it."""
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
    """Put the configuration, retrying S3's eventually-consistent destination-policy read: the put
    can fail InvalidArgument seconds after the policy is written, even once the destination's own
    Get returns it, so retrying the put is the barrier."""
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
