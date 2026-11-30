"""refarch-s3ev-absent-notification-returns-no-configuration-keys."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-absent-notification-returns-no-configuration-keys"
GROUP = "environment-fidelity"
SERVICES = ["s3"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket with no notification configuration answers with NO configuration keys at all.

    Real AWS omits every configuration key rather than returning empty lists, and installing one
    target then makes exactly that one key appear.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketNotificationConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    body = _notification(ctx, bucket)
    assert body == {}, (
        f"an unconfigured bucket answered GetBucketNotificationConfiguration with {body!r}; real "
        f"AWS returns no configuration keys at all, and the notification handler's "
        f"Object.entries(currentConfiguration) loop depends on that emptiness"
    )
    for key in ("QueueConfigurations", "TopicConfigurations", "LambdaFunctionConfigurations",
                "EventBridgeConfiguration"):
        assert key not in body, (
            f"{key!r} is present on an unconfigured bucket ({body[key]!r}); an emulator that fills "
            f"it in as an empty container has changed the handler's runtime behaviour while looking "
            f"correct"
        )

    # The control: the same call after a target IS installed must report exactly one key, so the
    # emptiness above is a real answer about this bucket and not a call that returns nothing always.
    queue = _make_queue(ctx, bucket)
    _install(ctx, bucket, {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "QueueArn": queue["arn"],
    }]})
    after = _notification(ctx, bucket)
    assert sorted(after) == ["QueueConfigurations"], (
        f"after installing one queue target the configuration keys are {sorted(after)!r}, "
        f"expected exactly ['QueueConfigurations']"
    )
    assert len(after["QueueConfigurations"]) == 1, (
        f"the bucket reports {len(after['QueueConfigurations'])} queue configurations, expected 1: "
        f"{after['QueueConfigurations']!r}"
    )


def _notification(ctx, bucket: str) -> dict:
    """The notification configuration BODY — the envelope's metadata is not part of the claim."""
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
    import json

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
    that read lags: measured failing InvalidArgument ~3 s after the policy was written while
    GetQueueAttributes already returned it, so the queue's own read is NOT the barrier — retrying
    the put is.
    """
    import time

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
