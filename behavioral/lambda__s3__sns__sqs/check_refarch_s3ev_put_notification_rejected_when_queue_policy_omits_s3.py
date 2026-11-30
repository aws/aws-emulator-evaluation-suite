"""refarch-s3ev-put-notification-rejected-when-queue-policy-omits-s3."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-put-notification-rejected-when-queue-policy-omits-s3"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']

_VALIDATION_MESSAGE = "Unable to validate the following destination configurations"
_QUEUE_REASON = (
    "Permissions on the destination queue do not allow S3 to publish notifications from this "
    "bucket"
)


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketNotificationConfiguration is rejected while the queue policy omits
    s3.amazonaws.com, and the identical call succeeds once that one statement is added."""
    bucket = _make_bucket(ctx)
    queue = _bare_queue(ctx)
    config = {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
        "QueueArn": queue["arn"],
    }]}
    err = _error(lambda: ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=config))
    got = (err.get("Code"), err.get("Message"))
    assert got == ("InvalidArgument", _VALIDATION_MESSAGE), (
        f"a put naming a queue whose policy does not allow s3.amazonaws.com returned {got!r}, "
        f"expected ('InvalidArgument', {_VALIDATION_MESSAGE!r})"
    )
    assert err.get("ArgumentName1") == queue["arn"], (
        f"the rejection names destination {err.get('ArgumentName1')!r}, expected the queue "
        f"{queue['arn']!r}"
    )
    assert err.get("ArgumentValue1") == _QUEUE_REASON, (
        f"the per-destination reason is {err.get('ArgumentValue1')!r}, expected {_QUEUE_REASON!r} "
        f"— a permission gap reads differently from a nonexistent destination"
    )
    # The effect is absent: a rejected put must leave the bucket exactly as it was.
    body = _notification(ctx, bucket)
    assert body == {}, (
        f"the rejected put still installed {body!r} — a destination that failed validation must "
        f"leave no configuration behind"
    )

    # The positive control, one thing changed: the same request, after the one missing statement.
    _allow_s3(ctx, queue, bucket)
    _install(ctx, bucket, config)
    after = _notification(ctx, bucket)
    assert len(after.get("QueueConfigurations") or []) == 1, (
        f"the identical put still did not install after the queue policy allowed "
        f"s3.amazonaws.com: {after!r}"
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
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise

def _bare_queue(ctx) -> dict:
    """A queue with NO resource policy — the one thing broken in the authorization negative."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-refarch-s3ev-q-"),
                           tags={"sim2real:managed": "true"})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}

def _allow_s3(ctx, queue: dict, bucket: str) -> None:
    """Add the statement the stack grants: s3.amazonaws.com may SendMessage from *bucket*."""
    ctx.client("sqs").set_queue_attributes(QueueUrl=queue["url"], Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": ["sqs:SendMessage", "sqs:GetQueueAttributes", "sqs:GetQueueUrl"],
            "Resource": queue["arn"],
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}},
        }],
    })})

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

def _error(fn) -> dict:
    """The botocore Error dict fn() raises.

    RAISES when the call unexpectedly SUCCEEDS rather than returning a falsy sentinel: an emulator
    that accepts input real AWS rejects is the strongest signal available here.
    """
    try:
        fn()
    except ClientError as exc:
        return dict(exc.response.get("Error", {}))
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, which is the whole claim")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
