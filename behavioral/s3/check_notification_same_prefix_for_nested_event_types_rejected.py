"""notification-same-prefix-for-nested-event-types-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-same-prefix-for-nested-event-types-rejected"
GROUP = "notifications"
SERVICES = ["s3"]

_PREFIX = "image/"
_OVERLAP = (
    "InvalidArgument",
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type.",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _tolerating(undo, *absent: str):
    """Teardown running ``undo``; only the named not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _event_queue(ctx, sqs, bucket: str) -> tuple[str, str]:
    """A queue S3 may deliver ``bucket``'s events to; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name("evty-q-"))["QueueUrl"]
    ctx.on_cleanup(_tolerating(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "FromBucket",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {
                "ArnEquals": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
    return url, arn


def _config(rule_id: str, arn: str, event: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": arn,
        "Events": [event],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": _PREFIX}]}},
    }


def _put_once_destinations_validate(ctx, s3, bucket: str, configs: list[dict]) -> None:
    """Put ``configs``, retrying only while S3 cannot yet validate the new queue policies."""
    stop = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300) - 120))
    pause = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": configs}
            )
            return
        except ClientError as exc:
            if "Unable to validate the following destination configurations" not in exc.response["Error"].get("Message", ""):
                raise
            if time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("the queue destinations did not validate within 10 attempts")


def _read(s3, bucket: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Config id -> (queue arn, sorted events) as stored."""
    got = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    return {c["Id"]: (c["QueueArn"], tuple(sorted(c["Events"]))) for c in got}


def _held(sqs, url: str) -> int:
    """Messages still on the queue, visible or in flight."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    return sum(int(attrs[n]) for n in names)


def _await(ctx, sqs, urls: dict[str, str], got: dict[str, list], need: dict[str, tuple[str, str]]) -> None:
    """Read each queue into ``got`` until it holds the pair ``need`` names for it; raise at the deadline."""
    stop = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 300) - 90))
    while not all(need[q] in got[q] for q in urls):
        if time.monotonic() > stop:
            raise AssertionError(f"events did not reach both queues; read {got!r}")
        for q, url in urls.items():
            got[q].extend(_events(sqs, url))


def _events(sqs, url: str) -> list[tuple[str, str]]:
    """(eventName, key) pairs of the records waiting on the queue, deleting what it reads."""
    pairs = []
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", []):
        for rec in json.loads(m["Body"]).get("Records", []):
            pairs.append((rec["eventName"], rec["s3"]["object"]["key"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return pairs


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """One prefix may filter two rules only when their event types are disjoint: ObjectCreated:*
    beside ObjectCreated:Put is refused, ObjectCreated:Put beside ObjectRemoved:* installs and
    sends each event only to its own queue.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("evty-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_tolerating(lambda: _purge(s3, bucket), "NoSuchBucket"))

    made_url, made_arn = _event_queue(ctx, sqs, bucket)
    gone_url, gone_arn = _event_queue(ctx, sqs, bucket)

    disjoint = [
        _config("created", made_arn, "s3:ObjectCreated:Put"),
        _config("removed", gone_arn, "s3:ObjectRemoved:*"),
    ]
    _put_once_destinations_validate(ctx, s3, bucket, disjoint)
    want = {
        "created": (made_arn, ("s3:ObjectCreated:Put",)),
        "removed": (gone_arn, ("s3:ObjectRemoved:*",)),
    }
    assert _read(s3, bucket) == want, f"the disjoint event rules read back as {_read(s3, bucket)!r}"

    # ObjectCreated:* includes ObjectCreated:Put, so the same prefix now matches one event twice.
    nested = [
        _config("created", made_arn, "s3:ObjectCreated:Put"),
        _config("removed", gone_arn, "s3:ObjectCreated:*"),
    ]
    got = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": nested}
    ))
    assert got == _OVERLAP, f"nested event types under one prefix were answered {got!r}, expected {_OVERLAP!r}"
    after = _read(s3, bucket)
    assert after == want, f"the refused put changed the stored rules to {after!r}"

    key = f"{_PREFIX}tile.png"
    s3.put_object(Bucket=bucket, Key=key, Body=b"\x89PNG")
    s3.delete_object(Bucket=bucket, Key=key)
    urls = {"created": made_url, "removed": gone_url}
    got: dict[str, list[tuple[str, str]]] = {"created": [], "removed": []}
    _await(ctx, sqs, urls, got, {"created": ("ObjectCreated:Put", key), "removed": ("ObjectRemoved:Delete", key)})

    # A second put and delete, made after the first pair was delivered, bound the window in which a
    # stray copy of a first event could still reach the other queue.
    later = f"{_PREFIX}icon.png"
    s3.put_object(Bucket=bucket, Key=later, Body=b"\x89PNG")
    s3.delete_object(Bucket=bucket, Key=later)
    _await(ctx, sqs, urls, got, {"created": ("ObjectCreated:Put", later), "removed": ("ObjectRemoved:Delete", later)})
    for q, url in urls.items():
        for _ in range(10):
            extra = _events(sqs, url)
            if not extra:
                break
            got[q].extend(extra)
        else:
            raise AssertionError(f"the {q} queue was still delivering after 10 receives; read {got[q]!r}")
        left = _held(sqs, url)
        assert left == 0, f"the {q} queue still holds {left} message(s) after an empty receive"
    created = {("ObjectCreated:Put", key), ("ObjectCreated:Put", later)}
    removed = {("ObjectRemoved:Delete", key), ("ObjectRemoved:Delete", later)}
    assert set(got["created"]) == created, f"the created-events queue received {got['created']!r}"
    assert set(got["removed"]) == removed, f"the removed-events queue received {got['removed']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
