"""refarch-s3ev-put-notification-rejects-nonexistent-queue-arn."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-put-notification-rejects-nonexistent-queue-arn"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']

_UNABLE_TO_VALIDATE = "Unable to validate the following destination configurations"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A well-formed ARN naming a queue that does not exist is rejected with InvalidArgument and the
    exact destination-validation message, distinct from the policy-denial case. The rejection holds,
    with the valid entry left uninstalled, even when the ghost ARN rides alongside a real queue."""
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    ghost = queue["arn"] + "-does-not-exist"
    code, message = _error(lambda: ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [{
            "Id": "SampleQueueNotification",
            "Events": ["s3:ObjectCreated:*"],
            "QueueArn": ghost,
        }]}))
    assert code == "InvalidArgument", (
        f"a put naming the nonexistent queue {ghost!r} raised {code!r}; real AWS resolves the "
        f"destination during PutBucketNotificationConfiguration and rejects it with InvalidArgument"
    )
    assert message == _UNABLE_TO_VALIDATE, (
        f"the nonexistent destination was refused with InvalidArgument but the message was "
        f"{message!r}; want the exact {_UNABLE_TO_VALIDATE!r} that pins the refusal to the one "
        f"thing this check broke"
    )
    body = _notification(ctx, bucket)
    assert body == {}, (
        f"the rejected put left {body!r} on the bucket; a configuration naming a nonexistent "
        f"destination must not be stored"
    )

    # Mix the ghost with a real, permitted queue in one call, on disjoint event types so the
    # overlap check never fires: the whole put must still be refused, and the valid entry must
    # not be installed on its own.
    mixed_ghost = queue["arn"] + "-also-missing"
    mixed_code, mixed_message = _error(lambda: ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [{
            "Id": "RealQueueNotification",
            "Events": ["s3:ObjectCreated:Put"],
            "QueueArn": queue["arn"],
        }, {
            "Id": "GhostQueueNotification",
            "Events": ["s3:ObjectRemoved:*"],
            "QueueArn": mixed_ghost,
        }]}))
    assert mixed_code == "InvalidArgument", (
        f"a put mixing the real queue {queue['arn']!r} with the nonexistent queue {mixed_ghost!r} "
        f"raised {mixed_code!r}; a sibling entry's bad destination must still void the whole call"
    )
    assert mixed_message == _UNABLE_TO_VALIDATE, (
        f"the mixed-destination refusal message was {mixed_message!r}, want the exact "
        f"{_UNABLE_TO_VALIDATE!r}"
    )
    mixed_body = _notification(ctx, bucket)
    assert mixed_body == {}, (
        f"a put mixing one valid queue with one nonexistent queue left {mixed_body!r} on the "
        f"bucket; the valid entry must not be installed when a sibling entry in the same call "
        f"is invalid"
    )

    # The control: the real queue, everything else identical.
    _install(ctx, bucket, {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "QueueArn": queue["arn"],
    }]})
    after = _notification(ctx, bucket)
    assert (after.get("QueueConfigurations") or [{}])[0].get("QueueArn") == queue["arn"], (
        f"the same put against the existing queue did not install it: {after!r}"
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

def _error(fn) -> tuple[str, str]:
    """The botocore error (code, message) fn() raises.

    RAISES when the call unexpectedly SUCCEEDS rather than returning a falsy sentinel: an emulator
    that accepts input real AWS rejects is the strongest signal available here, and returning ""
    would report it as a mere code mismatch. The message is returned too because S3 answers every
    notification-validation failure with the same generic InvalidArgument code.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, which is the whole claim")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
