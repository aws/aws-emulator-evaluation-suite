"""refarch-s3ev-queue-configuration-round-trips-capitalised-filter-rules."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-queue-configuration-round-trips-capitalised-filter-rules"
GROUP = "s3-event-notifications"
SERVICES = ["s3", "sqs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A QueueConfiguration round-trips: S3 capitalises lower-case FilterRule names while the
    caller-supplied Id, QueueArn and Events survive untouched and FilterRules stays a list-of-maps.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    sent = {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [
            {"Name": "prefix", "Value": "CategoryA/"},
            {"Name": "suffix", "Value": ".csv"},
        ]}},
        "QueueArn": queue["arn"],
    }]}
    _install(ctx, bucket, sent)

    got = _notification(ctx, bucket)
    assert sorted(got) == ["QueueConfigurations"], (
        f"configuration keys are {sorted(got)!r}, expected exactly ['QueueConfigurations']"
    )
    entry = got["QueueConfigurations"][0]
    assert entry["Id"] == "SampleQueueNotification", (
        f"the stored Id is {entry['Id']!r}, not the declared 'SampleQueueNotification' — S3 keeps a "
        f"caller-supplied Id rather than generating one"
    )
    assert entry["QueueArn"] == queue["arn"], (
        f"the stored destination is {entry['QueueArn']!r}, not {queue['arn']!r}"
    )
    assert entry["Events"] == ["s3:ObjectCreated:*"], (
        f"the stored events are {entry['Events']!r}; the wildcard form must survive rather than "
        f"being expanded into the concrete Put/Post/Copy/CompleteMultipartUpload list"
    )

    rules = entry["Filter"]["Key"]["FilterRules"]
    assert isinstance(rules, list) and all(isinstance(r, dict) for r in rules), (
        f"FilterRules came back as {type(rules).__name__} holding "
        f"{[type(r).__name__ for r in rules] if isinstance(rules, list) else rules!r}; a "
        f"list-of-maps must stay a list-of-maps and not be flattened into one map"
    )
    assert [r["Name"] for r in rules] == ["Prefix", "Suffix"], (
        f"the stored rule names are {[r['Name'] for r in rules]!r}; real AWS re-cases the "
        f"lower-case names the stack sends to ['Prefix', 'Suffix'] and preserves their "
        f"order"
    )
    assert [r["Value"] for r in rules] == ["CategoryA/", ".csv"], (
        f"the stored rule values are {[r['Value'] for r in rules]!r}, expected "
        f"['CategoryA/', '.csv'] — the VALUES are literal and untouched, unlike the names"
    )


def _notification(ctx, bucket: str) -> dict:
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

    Measured: the put fails InvalidArgument ~3 s after the queue policy was written while
    GetQueueAttributes already returns it, so the queue's own read is not the barrier.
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
