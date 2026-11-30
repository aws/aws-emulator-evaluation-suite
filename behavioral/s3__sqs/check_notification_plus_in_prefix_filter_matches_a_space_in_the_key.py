"""notification-plus-in-prefix-filter-matches-a-space-in-the-key."""

from __future__ import annotations

import json
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-plus-in-prefix-filter-matches-a-space-in-the-key"
GROUP = "event-filtering"
SERVICES = ["s3", "sqs"]

# The filter writes the space of "year end/" as "+", the form the event key itself uses.
_FILTER_PREFIX = "year+end/"
_SPACE_KEY = "year end/ledger.csv"
_PLUS_KEY = "year+end/ledger.csv"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _object_keys(sqs, url: str) -> list[str]:
    """Decoded object keys of the S3 records in one receive; test events carry none."""
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    keys: list[str] = []
    for msg in out.get("Messages", []):
        body = json.loads(msg["Body"])
        for rec in body.get("Records", []):
            keys.append(urllib.parse.unquote_plus(rec["s3"]["object"]["key"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return keys


def _configure(ctx, s3, bucket: str, queue_arn: str) -> None:
    """Put the notification, retrying while S3 cannot yet validate the new queue policy."""
    config = {
        "QueueConfigurations": [{
            "Id": "space-prefix",
            "QueueArn": queue_arn,
            "Events": ["s3:ObjectCreated:Put"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": _FILTER_PREFIX}]}},
        }]
    }
    for attempt in range(8):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument" or attempt == 7:
                raise
            if ctx.time_left() < 60:
                raise
        time.sleep(min(2 ** attempt, 16))


@tags(
    "axis:negative-delivery",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A "+" in a notification prefix filter stands for a space: a key with a space under that
    prefix notifies, while a key holding a literal "+" there does not.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-nsp")
    queue = ctx.unique_name("sim2real-nsp")

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {
                "ArnEquals": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    _configure(ctx, s3, bucket, queue_arn)

    stored = s3.get_bucket_notification_configuration(Bucket=bucket)["QueueConfigurations"]
    rules = stored[0]["Filter"]["Key"]["FilterRules"]
    assert rules == [{"Name": "Prefix", "Value": _FILTER_PREFIX}], (
        f"the stored filter rules are {rules!r}, expected the prefix {_FILTER_PREFIX!r} as written"
    )

    s3.put_object(Bucket=bucket, Key=_PLUS_KEY, Body=b"literal plus")
    s3.put_object(Bucket=bucket, Key=_SPACE_KEY, Body=b"space")

    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 90.0))
    while _SPACE_KEY not in seen:
        assert time.monotonic() < deadline, (
            f"no event for {_SPACE_KEY!r} arrived; keys seen were {seen!r}"
        )
        seen.extend(_object_keys(sqs, url))
    latency = time.monotonic() - start

    # Hold the queue open well past the positive's own latency for the literal-plus key.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_object_keys(sqs, url))
    assert _PLUS_KEY not in seen, (
        f"the key with a literal '+' matched the filter; keys seen were {seen!r}"
    )
    assert set(seen) == {_SPACE_KEY}, f"unexpected keys were delivered: {seen!r}"

    listed = sorted(
        o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    )
    assert listed == sorted([_PLUS_KEY, _SPACE_KEY]), f"the bucket holds {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
