"""refarch-s3ev-categorya-object-created-delivers-record-to-queue."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-s3ev-categorya-object-created-delivers-record-to-queue"
GROUP = "s3-event-notifications"
SERVICES = ['s3', 'sqs']

#: The arming term is an unbounded upper tail, not a budget: measured 0.1 s in this account
#: and 300-330 s elsewhere in this scenario; this suite's own lifecycle check MEASURED 27 rounds
#: of ~290 s on one run and round 1 on another. Declared above 300 s deliberately, which is also
#: what lifts this suite's re-validation wrapper to 1800 s.
_DELIVERY_DEADLINE_S = 600.0


@tags("axis:happy-path", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """An object created under CategoryA/ delivers an ObjectCreated record naming that exact key.

    No wire fixture reaches this: the assertion is that a SECOND service received a message,
    derived from the first service's side effect, whose payload names the bucket, key and event.
    """
    bucket = _make_bucket(ctx)
    queue = _make_queue(ctx, bucket)
    _install(ctx, bucket, {"QueueConfigurations": [{
        "Id": "SampleQueueNotification",
        "Events": ["s3:ObjectCreated:*"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "CategoryA/"}]}},
        "QueueArn": queue["arn"],
    }]})
    s3 = ctx.client("s3")
    body = b"id,name\n1,alpha\n"

    def upload(rnd: int) -> list[str]:
        key = f"CategoryA/test{rnd}.csv"
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        return [key]

    got = _await_records(ctx, queue["url"], upload, deadline_s=_DELIVERY_DEADLINE_S)
    keys = [r["s3"]["object"]["key"] for r in got["records"]]
    assert set(keys) <= set(got["uploaded"]), (
        f"the queue received records for {sorted(set(keys) - set(got['uploaded']))!r}, which no "
        f"upload in this check produced — expected only keys from {got['uploaded']!r}"
    )
    rec = got["records"][0]
    assert rec["eventName"].startswith("ObjectCreated:"), (
        f"the record's eventName is {rec['eventName']!r}; a PutObject must be reported as one of "
        f"the ObjectCreated:* family, which is what the configured s3:ObjectCreated:* subscribes to"
    )
    assert rec["s3"]["bucket"]["name"] == bucket, (
        f"the record names bucket {rec['s3']['bucket']['name']!r}, not {bucket!r}"
    )
    assert rec["s3"]["object"]["size"] == len(body), (
        f"the record reports size {rec['s3']['object']['size']!r} for a {len(body)}-byte object — "
        f"the payload carries the object's real metadata, not a placeholder"
    )
    assert rec["eventSource"] == "aws:s3", (
        f"the record's eventSource is {rec['eventSource']!r}, expected 'aws:s3'"
    )
    print(f"  [delivery] armed on round {got['rounds']}", flush=True)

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

def _await_records(ctx, url: str, upload, *, deadline_s: float) -> dict:
    """Poll for the first S3 record, uploading a NEW key every round.

    A new key each round because an event that fires before the configuration arms is DROPPED and
    never redelivered, so a single probe can be lost with no recovery. Arming is an unbounded upper
    tail rather than a budget — measured 0.1 s here and 300-330 s elsewhere in this scenario — so
    this polls to the condition and never asserts the typical case.
    """
    end = time.monotonic() + deadline_s
    uploaded: list[str] = []
    rnd = 0
    while time.monotonic() < end:
        rnd += 1
        uploaded.extend(upload(rnd))
        drained = _drain(ctx, url, seconds=10.0)
        if drained["records"]:
            return {"rounds": rnd, "uploaded": uploaded, **drained}
    raise AssertionError(
        f"no S3 event record reached the queue within {deadline_s}s over {rnd} round(s), having "
        f"uploaded {uploaded!r} — the notification configuration never armed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
