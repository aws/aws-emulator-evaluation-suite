"""refarch-s3ev-put-notification-rejects-ambiguous-overlapping-rules."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-put-notification-rejects-ambiguous-overlapping-rules"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']

#: The exact rejection S3 returns for two QueueConfigurations whose prefixes both match one key
#: for one event type (measured against real AWS).
_OVERLAP_MESSAGE = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type."
)


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two ObjectCreated rules whose prefixes overlap are refused whole, the prior configuration
    survives untouched, and a disjoint pair of the same shape is accepted — pinning the refusal to
    the overlap, not the rule count.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)

    def entry(rid: str, prefix: str) -> dict:
        return {"Id": rid, "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": prefix}]}},
                "QueueArn": queue["arn"]}

    # Drain the destination-policy propagation window with an accepted solo entry first, so the
    # overlap rejection below cannot be InvalidArgument for THAT reason wearing a different hat.
    _install(ctx, bucket, {"QueueConfigurations": [entry("SampleQueueNotification", "CategoryA/")]})

    err = _client_error(lambda: ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [
            entry("SampleQueueNotification", "CategoryA/"),
            entry("Overlapping", "CategoryA/sub/"),
        ]}))
    assert err.get("Code") == "InvalidArgument", (
        f"two overlapping ObjectCreated prefix rules raised {err!r}; real AWS refuses the "
        f"document as ambiguously defined with InvalidArgument"
    )
    assert err.get("Message") == _OVERLAP_MESSAGE, (
        f"the overlap rejection message read {err.get('Message')!r}, expected {_OVERLAP_MESSAGE!r}"
    )

    installed = {c["Id"] for c in _notification(ctx, bucket).get("QueueConfigurations") or []}
    assert installed == {"SampleQueueNotification"}, (
        f"the rejected replace must leave the prior solo configuration intact — the bucket holds "
        f"{installed!r}"
    )

    # The control: two entries, same event type, DISJOINT prefixes — accepted.
    _install(ctx, bucket, {"QueueConfigurations": [
        entry("SampleQueueNotification", "CategoryA/"),
        entry("Disjoint", "CategoryC/"),
    ]})
    after = {c["Id"] for c in _notification(ctx, bucket).get("QueueConfigurations") or []}
    assert after == {"SampleQueueNotification", "Disjoint"}, (
        f"the disjoint pair did not install as two entries: {after!r} — the rejection above must be "
        f"about the overlap and not about there being two rules"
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

def _client_error(fn) -> dict:
    """The botocore Error dict fn() raises.

    RAISES when the call unexpectedly SUCCEEDS rather than returning a falsy sentinel: an emulator
    that accepts input real AWS rejects is the strongest signal available here.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, which is the whole claim")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
