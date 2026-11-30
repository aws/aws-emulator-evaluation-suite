"""refarch-s3ev-cli-installed-notification-matches-sdk-round-trip."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "refarch-s3ev-cli-installed-notification-matches-sdk-round-trip"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The same configuration installed through the `aws` CLI reads back identically to the SDK's.

    Checked both directions: the CLI must read what the SDK wrote, and the SDK must read what the
    CLI wrote, including the filter-rule re-casing S3 applies to the stored configuration.
    """
    import subprocess

    require_tools("aws")
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    config = {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
        "QueueArn": queue["arn"],
    }]}
    _install(ctx, bucket, config)
    via_sdk = _notification(ctx, bucket)

    proc = subprocess.run(
        ["aws", "s3api", "get-bucket-notification-configuration", "--bucket", bucket,
         "--region", ctx.region, "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"the aws CLI read failed: {proc.stderr[-400:]!r}"
    via_cli = json.loads(proc.stdout)
    assert via_cli == via_sdk, (
        f"the CLI reports {via_cli!r} while the SDK reports {via_sdk!r} for the same bucket; two "
        f"clients must agree on the stored configuration"
    )

    # And the reverse direction: the CLI WRITES, the SDK reads it back.
    ctx.client("s3").put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={})
    written = {"QueueConfigurations": [{
        "Id": "CliInstalled",
        "QueueArn": queue["arn"],
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": ".csv"}]}},
    }]}
    proc = subprocess.run(
        ["aws", "s3api", "put-bucket-notification-configuration", "--bucket", bucket,
         "--region", ctx.region, "--notification-configuration", json.dumps(written)],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"the aws CLI write failed: {proc.stderr[-400:]!r}"
    got = _notification(ctx, bucket)
    entry = (got.get("QueueConfigurations") or [{}])[0]
    assert entry.get("Id") == "CliInstalled", (
        f"the SDK does not see the CLI-installed entry: {got!r}"
    )
    assert entry["Filter"]["Key"]["FilterRules"] == [{"Name": "Suffix", "Value": ".csv"}], (
        f"the CLI-installed filter reads back as "
        f"{entry['Filter']['Key']['FilterRules']!r}, expected the same re-cased single suffix rule "
        f"the SDK path produces"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
