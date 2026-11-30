"""refarch-s3ev-installing-queue-configuration-delivers-s3-test-event."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-installing-queue-configuration-delivers-s3-test-event"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']

#: Measured: the probe arrives within a second of the put. Generous, and polled, not slept.
_TEST_EVENT_DEADLINE_S = 120.0


@tags("axis:happy-path", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """Installing a queue configuration makes S3 deliver one s3:TestEvent probe to the destination.

    The probe carries no `Records` key, so a consumer that unpacks `Records` unconditionally
    breaks on the first message a freshly wired queue ever receives.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    _install(ctx, bucket, {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
        "QueueArn": queue["arn"],
    }]})

    end = time.monotonic() + _TEST_EVENT_DEADLINE_S
    seen: dict = {"records": [], "tests": []}
    while time.monotonic() < end and not seen["tests"]:
        got = _drain(ctx, queue["url"], seconds=10.0)
        seen["records"].extend(got["records"])
        seen["tests"].extend(got["tests"])
    assert len(seen["tests"]) == 1, (
        f"the queue received {len(seen['tests'])} s3:TestEvent probe(s) within "
        f"{_TEST_EVENT_DEADLINE_S}s, expected exactly 1 — real AWS validates the destination by "
        f"sending one, and it is every consumer's first message"
    )
    probe = seen["tests"][0]
    assert probe.get("Service") == "Amazon S3", (
        f"the probe's Service field is {probe.get('Service')!r}, expected 'Amazon S3': {probe!r}"
    )
    assert probe.get("Bucket") == bucket, (
        f"the probe names bucket {probe.get('Bucket')!r}, not {bucket!r} — it must identify the "
        f"bucket whose configuration was just installed"
    )
    assert "Records" not in probe, (
        f"the probe carries a Records key ({probe!r}); it is not an object event and a consumer "
        f"that unpacks Records unconditionally breaks on it"
    )
    assert seen["records"] == [], (
        f"the queue received object event records before any object was uploaded: "
        f"{[r['s3']['object']['key'] for r in seen['records']]!r}"
    )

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

def _drain(ctx, url: str, *, seconds: float = 10.0) -> dict:
    """Everything the queue holds within *seconds*, split into S3 records and s3:TestEvent probes.

    Installing a notification configuration makes S3 send one `s3:TestEvent` message that carries
    no `Records` key at all, so a delivery assertion that reads `Records` blindly trips over the
    first message it will ever see. Measured: the TestEvent arrives within a second of the put.
    """
    sqs = ctx.client("sqs")
    records: list[dict] = []
    tests: list[dict] = []
    end = time.monotonic() + seconds
    while True:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages") or []:
            body = json.loads(msg["Body"])
            inner = body
            if "Message" in body and "TopicArn" in body:
                # An SNS envelope: the S3 event is a JSON string inside `Message`.
                inner = json.loads(body["Message"])
                tests.extend([inner] if inner.get("Event") == "s3:TestEvent" else [])
                records.extend(inner.get("Records") or [])
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
                continue
            if inner.get("Event") == "s3:TestEvent":
                tests.append(inner)
            records.extend(inner.get("Records") or [])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if time.monotonic() >= end:
            return {"records": records, "tests": tests}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
