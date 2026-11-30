"""notification-same-prefix-split-by-event-type-routes-each-event-to-its-own-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-same-prefix-split-by-event-type-routes-each-event-to-its-own-configuration"
GROUP = "notifications"
SERVICES = ["s3"]

_PREFIX = "image/"
_OVERLAP_MESSAGE = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type."
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; an accepted call is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the overlapping configuration was accepted: {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _records(sqs, url: str) -> list[dict]:
    """Every S3 event record one receive returns, deleting what it read; test events are dropped."""
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    found = []
    for msg in out.get("Messages", []):
        body = json.loads(msg["Body"])
        found.extend(body.get("Records", []))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return found


def _pairs_by_key(ctx, sqs, url: str, expected: dict[str, set]) -> dict[str, set]:
    """Poll until every expected (eventName, configurationId) pair has arrived for its key.

    Every record read along the way is kept, so a pair delivered beside the expected ones is
    returned too.
    """
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60.0))
    got: dict[str, set] = {}
    while time.monotonic() < deadline:
        for rec in _records(sqs, url):
            pair = (rec.get("eventName"), rec["s3"].get("configurationId"))
            got.setdefault(rec["s3"]["object"]["key"], set()).add(pair)
        if all(want <= got.get(key, set()) for key, want in expected.items()):
            return got
    raise AssertionError(f"not every expected record arrived; expected {expected!r}, got {got!r}")


def _by_id(stored: list[dict]) -> dict:
    return {c["Id"]: (c["Events"], c["Filter"]["Key"]["FilterRules"]) for c in stored}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Two queue configurations on the same prefix are accepted when their event types differ, and
    each event is delivered under its own configuration Id; a third configuration on that prefix
    sharing an event type is refused InvalidArgument and the stored configuration is unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3, sqs = ctx.client("s3"), ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-behav-nsp-")
    queue_name = ctx.unique_name("sim2real-behav-nsp-")

    created = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        created["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**created)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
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

    def queue_config(cfg_id: str, events: list[str]) -> dict:
        return {
            "Id": cfg_id,
            "QueueArn": queue_arn,
            "Events": events,
            "Filter": {"Key": {"FilterRules": [{"Name": "Prefix", "Value": _PREFIX}]}},
        }

    split = [queue_config("on-put", ["s3:ObjectCreated:Put"]),
             queue_config("on-remove", ["s3:ObjectRemoved:*"])]
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": split})

    stored = s3.get_bucket_notification_configuration(Bucket=bucket)["QueueConfigurations"]
    accepted = {
        "on-put": (["s3:ObjectCreated:Put"], [{"Name": "Prefix", "Value": _PREFIX}]),
        "on-remove": (["s3:ObjectRemoved:*"], [{"Name": "Prefix", "Value": _PREFIX}]),
    }
    assert _by_id(stored) == accepted, f"stored queue configurations read back as {_by_id(stored)!r}"

    # The later key's events are the control: waiting for them too leaves time for any record
    # the first key's events would produce under the other configuration.
    keys = [f"{_PREFIX}{ctx.unique_name(stem)}.png" for stem in ("pic-", "later-")]
    for key in keys:
        s3.put_object(Bucket=bucket, Key=key, Body=b"\x89PNG-bytes")
        s3.delete_object(Bucket=bucket, Key=key)
    want = {("ObjectCreated:Put", "on-put"), ("ObjectRemoved:Delete", "on-remove")}
    got = _pairs_by_key(ctx, sqs, url, {key: want for key in keys})
    assert got == {key: want for key in keys}, (
        f"records delivered per key as {got!r}; expected each key's PUT only under 'on-put' "
        "and its DELETE only under 'on-remove'"
    )

    # ObjectCreated:* shares ObjectCreated:Put with "on-put" on the identical prefix.
    clash = split + [queue_config("on-any-create", ["s3:ObjectCreated:*"])]
    refused = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": clash}))
    assert refused == ("InvalidArgument", _OVERLAP_MESSAGE), (
        f"a third configuration sharing an event type on {_PREFIX!r} gave {refused!r}, "
        f"expected ('InvalidArgument', {_OVERLAP_MESSAGE!r})"
    )

    after = s3.get_bucket_notification_configuration(Bucket=bucket)["QueueConfigurations"]
    assert _by_id(after) == accepted, (
        f"after the refused put the stored queue configurations read {_by_id(after)!r}, "
        f"expected the accepted {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
