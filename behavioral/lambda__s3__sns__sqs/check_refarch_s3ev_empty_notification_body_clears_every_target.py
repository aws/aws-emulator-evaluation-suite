"""refarch-s3ev-empty-notification-body-clears-every-target."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-empty-notification-body-clears-every-target"
GROUP = "environment-fidelity"
SERVICES = ['s3', 'sns', 'sqs']


@tags("axis:happy-path", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """PutBucketNotificationConfiguration with an empty body clears every destination family at
    once — a queue target and a topic target together, not just whichever family a per-type
    merge happens to visit.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    topic = _make_topic(ctx, bucket)
    _install(ctx, bucket, {
        "QueueConfigurations": [{
            "Id": "SampleQueueNotification",
            "Events": ["s3:ObjectCreated:*"],
            "QueueArn": queue["arn"],
        }],
        "TopicConfigurations": [{
            "Id": "SampleSnsNotification",
            # A distinct event type: S3 rejects two configurations sharing one event type on the
            # same bucket, so the families must differ here to install both at once.
            "Events": ["s3:ObjectRemoved:*"],
            "TopicArn": topic,
        }],
    })
    # The positive control: both families demonstrably installed, so the absence below is about
    # the empty put and not about targets that were never configured.
    before = _notification(ctx, bucket)
    assert before.get("QueueConfigurations") and before.get("TopicConfigurations"), (
        f"the control failed: the bucket does not hold both the queue and topic targets that "
        f"were just installed ({before!r})"
    )

    ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={})

    after = _notification(ctx, bucket)
    assert after == {}, (
        f"after an empty-body put the bucket still reports {after!r}; real AWS treats the empty "
        f"document as the whole desired state and removes every target family in one put"
    )
    assert "QueueConfigurations" not in after and "TopicConfigurations" not in after, (
        f"a family survived the empty put as {after!r} — a merge that clears per-family rather "
        f"than wholesale would leave exactly this kind of stale key behind"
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
    """An SNS topic whose policy lets S3 in *bucket* publish to it, as the stack does."""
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
