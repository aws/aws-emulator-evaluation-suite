"""refarch-s3ev-put-notification-rejects-second-suffix-rule."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-put-notification-rejects-second-suffix-rule"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A single filter may carry at most one rule of a given kind: two suffix rules are rejected
    the same way two prefix rules are, each with the matching message. The control keeps one
    prefix and one suffix in the same filter, which real AWS accepts.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)

    def config(rules: list[dict]) -> dict:
        return {"QueueConfigurations": [{
            "Id": "SampleQueueNotification",
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": rules}},
            "QueueArn": queue["arn"],
        }]}

    got = _error(lambda: ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=config([
            {"Name": "suffix", "Value": ".csv"},
            {"Name": "suffix", "Value": ".tsv"},
        ])))
    assert got == ("InvalidArgument", "Cannot specify more than one suffix rule in a filter."), (
        f"two suffix rules in one filter raised {got!r}; real AWS rejects it with InvalidArgument "
        f"('Cannot specify more than one suffix rule in a filter.')"
    )
    body = _notification(ctx, bucket)
    assert body == {}, f"the rejected filter was stored anyway: {body!r}"

    _install(ctx, bucket, config([
        {"Name": "prefix", "Value": "CategoryA/"},
        {"Name": "suffix", "Value": ".csv"},
    ]))
    names = [r["Name"] for r in (_notification(ctx, bucket)["QueueConfigurations"][0]
                                 ["Filter"]["Key"]["FilterRules"])]
    assert names == ["Prefix", "Suffix"], (
        f"the control installed rules {names!r}; one prefix plus one suffix in the same filter is "
        f"legal, so the rejection above must be the duplicate RULE KIND rather than the rule count"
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
