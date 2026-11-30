"""suffix-filters-sharing-only-a-final-character-coexist-and-route-apart."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suffix-filters-sharing-only-a-final-character-coexist-and-route-apart"
GROUP = "notifications"
SERVICES = ["s3"]

_EVENT = "s3:ObjectCreated:*"
_OVERLAP_MESSAGE = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {result!r}")


def _rule(rule_id: str, queue_arn: str, suffix: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": queue_arn,
        "Events": [_EVENT],
        "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": suffix}]}},
    }


def _put_when_destination_validates(ctx, s3, bucket: str, config: dict) -> None:
    """Install ``config``, waiting out the queue policy's propagation, which S3 checks first."""
    delay = 1.0
    for _attempt in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration=config
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidArgument" or "validate" not in msg:
                raise
            if ctx.time_left() < 60:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("the queue destination never validated within 10 attempts")


def _drain(sqs, url: str, bucket: str) -> list[tuple[str, str]]:
    """(configurationId, key) of every record in one receive, each proven an object-created
    event on ``bucket``."""
    out = []
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    for m in msgs:
        body = json.loads(m["Body"])
        for rec in body.get("Records", []):
            event = rec.get("eventName", "")
            assert event.startswith("ObjectCreated:"), (
                f"a delivered record has eventName {event!r}, expected an ObjectCreated: event"
            )
            source = rec["s3"]["bucket"]["name"]
            assert source == bucket, (
                f"a delivered record names bucket {source!r}, expected {bucket!r}"
            )
            out.append((rec["s3"]["configurationId"], rec["s3"]["object"]["key"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:eventing",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "plane:control",
)
def run(ctx) -> None:
    """Suffixes '.jpg' and '.png' share only their last character, so both rules install for one
    event and each routes only its own keys; '.jpg' beside 'jpg' is refused as overlapping.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-sfxroute-")
    queue = ctx.unique_name("sim2real-sfxroute-")

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    assert isinstance(url, str) and url, (
        f"CreateQueue answered QueueUrl {type(url).__name__} {url!r}, expected a non-empty string"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    arn_shape = rf"^arn:aws:sqs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(queue)}$"
    assert re.match(arn_shape, queue_arn), (
        "GetQueueAttributes answered a QueueArn that is not arn:aws:sqs:<region>:<account>:<queue> "
        "for this region, account and queue name"
    )

    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(lambda: _empty(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                },
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    accepted = {
        "QueueConfigurations": [
            _rule("images-jpg", queue_arn, ".jpg"),
            _rule("images-png", queue_arn, ".png"),
        ]
    }
    _put_when_destination_validates(ctx, s3, bucket, accepted)
    stored = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    stored_suffixes = sorted(
        (c["Id"], c["Filter"]["Key"]["FilterRules"][0]["Value"]) for c in stored
    )
    assert stored_suffixes == [("images-jpg", ".jpg"), ("images-png", ".png")], (
        f"the stored queue rules are {stored_suffixes!r}, expected both suffix rules"
    )

    refused = {
        "QueueConfigurations": [
            _rule("images-jpg", queue_arn, ".jpg"),
            _rule("bare-jpg", queue_arn, "jpg"),
        ]
    }
    got = _refusal(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=refused
        )
    )
    assert got == ("InvalidArgument", _OVERLAP_MESSAGE), (
        f"suffixes '.jpg' and 'jpg' on one event answered {got!r}"
    )
    kept = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    assert sorted(c["Id"] for c in kept) == ["images-jpg", "images-png"], (
        f"the refused configuration replaced the stored rules: {sorted(c['Id'] for c in kept)!r}"
    )

    s3.put_object(Bucket=bucket, Key="notes.txt", Body=b"plain text")
    s3.put_object(Bucket=bucket, Key="photo.jpg", Body=b"jpeg bytes")
    s3.put_object(Bucket=bucket, Key="photo.png", Body=b"png bytes")

    want = {("images-jpg", "photo.jpg"), ("images-png", "photo.png")}
    seen: list[tuple[str, str]] = []
    started = time.monotonic()
    deadline = started + max(30.0, min(180.0, ctx.time_left() - 90))
    while not want <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue received {seen!r}, missing {sorted(want - set(seen))!r}")
        seen.extend(_drain(sqs, url, bucket))
    # The unmatched key's absence is held for three times the matched records' latency.
    latency = time.monotonic() - started
    tail_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < tail_end:
        seen.extend(_drain(sqs, url, bucket))

    assert set(seen) == want, (
        f"records routed as {sorted(set(seen))!r}; expected only {sorted(want)!r}"
    )


def _empty(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
