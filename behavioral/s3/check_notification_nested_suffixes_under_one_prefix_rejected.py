"""notification-nested-suffixes-under-one-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-nested-suffixes-under-one-prefix-rejected"
GROUP = "notifications"
SERVICES = ["s3"]

_EVENT = "s3:ObjectCreated:*"
_AMBIGUOUS = (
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


def _gone_ok(undo, *absent: str):
    """Teardown running ``undo``; only the named not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _queue(ctx, sqs, bucket: str) -> tuple[str, str]:
    """A queue that accepts S3 event deliveries from ``bucket`` only; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name("nsfx-q-"))["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "BucketEvents",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:*:*:{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _rule(rule_id: str, arn: str, prefix: str, suffix: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": arn,
        "Events": [_EVENT],
        "Filter": {"Key": {"FilterRules": [
            {"Name": "prefix", "Value": prefix},
            {"Name": "suffix", "Value": suffix},
        ]}},
    }


def _install(ctx, s3, bucket: str, rules: list[dict]) -> None:
    """Install ``rules``, waiting out the queue policies becoming visible to destination validation."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300) - 120))
    delay = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": rules}
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "Unable to validate the following destination configurations" not in msg:
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("queue destinations were still not validated after 10 attempts")


def _stored(s3, bucket: str) -> dict[str, tuple[str, str, str]]:
    """Rule id -> (queue arn, prefix, suffix) as GetBucketNotificationConfiguration reads it."""
    out = {}
    for c in s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", []):
        rules = {r["Name"].lower(): r["Value"] for r in c["Filter"]["Key"]["FilterRules"]}
        out[c["Id"]] = (c["QueueArn"], rules.get("prefix", ""), rules.get("suffix", ""))
    return out


def _waiting(sqs, url: str) -> int:
    """Messages the queue still holds, visible or in flight."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    return sum(int(attrs[n]) for n in names)


def _collect(ctx, sqs, queues: dict[str, str], seen: dict[str, list[str]], want: dict[str, str]) -> None:
    """Drain each queue into ``seen`` until it holds its key in ``want``; raise at the deadline."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 300) - 90))
    while not all(want[q] in seen[q] for q in queues):
        if time.monotonic() > deadline:
            raise AssertionError(f"event records did not reach both queues; read {seen!r}")
        for q, url in queues.items():
            seen[q].extend(_drain_keys(sqs, url))


def _drain_keys(sqs, url: str) -> list[str]:
    """Object keys of the event records waiting on the queue, deleting what it reads."""
    keys = []
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        body = json.loads(m["Body"])
        keys.extend(rec["s3"]["object"]["key"] for rec in body.get("Records", []))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return keys


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Two event rules whose suffixes nest (one ends the other) are refused as ambiguous under one
    prefix and the stored rules stay; under disjoint prefixes the same suffixes install and route
    each new object only to its own queue.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("nsfx-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))

    all_url, all_arn = _queue(ctx, sqs, bucket)
    rep_url, rep_arn = _queue(ctx, sqs, bucket)

    # Positive control: sibling suffixes under one prefix do not overlap.
    sibling = [_rule("all-csv", all_arn, "in/", ".csv"), _rule("json", rep_arn, "in/", ".json")]
    _install(ctx, s3, bucket, sibling)
    want_sibling = {"all-csv": (all_arn, "in/", ".csv"), "json": (rep_arn, "in/", ".json")}
    assert _stored(s3, bucket) == want_sibling, f"the sibling rules read back as {_stored(s3, bucket)!r}"

    # "report.csv" ends with ".csv": under the same prefix the two rules overlap.
    nested = [_rule("all-csv", all_arn, "in/", ".csv"), _rule("report", rep_arn, "in/", "report.csv")]
    got = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": nested}
    ))
    assert got == _AMBIGUOUS, f"nested suffixes under one prefix were answered {got!r}, expected {_AMBIGUOUS!r}"
    kept = _stored(s3, bucket)
    assert kept == want_sibling, f"the refused put changed the stored rules to {kept!r}"

    # Legal neighbour: the identical suffixes under prefixes that cannot both start one key.
    disjoint = [_rule("all-csv", all_arn, "in/", ".csv"), _rule("report", rep_arn, "out/", "report.csv")]
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": disjoint}
    )
    want_disjoint = {"all-csv": (all_arn, "in/", ".csv"), "report": (rep_arn, "out/", "report.csv")}
    stored = _stored(s3, bucket)
    assert stored == want_disjoint, f"the disjoint-prefix rules read back as {stored!r}"

    s3.put_object(Bucket=bucket, Key="in/daily.csv", Body=b"a,b\n")
    s3.put_object(Bucket=bucket, Key="out/report.csv", Body=b"c,d\n")
    queues = {"all": all_url, "report": rep_url}
    seen: dict[str, list[str]] = {"all": [], "report": []}
    _collect(ctx, sqs, queues, seen, {"all": "in/daily.csv", "report": "out/report.csv"})

    # A second object per rule, written after the first ones were delivered, bounds the window in
    # which a stray copy of a first object could still reach the other queue.
    s3.put_object(Bucket=bucket, Key="in/weekly.csv", Body=b"e,f\n")
    s3.put_object(Bucket=bucket, Key="out/q4/report.csv", Body=b"g,h\n")
    _collect(ctx, sqs, queues, seen, {"all": "in/weekly.csv", "report": "out/q4/report.csv"})
    for q, url in queues.items():
        for _ in range(10):
            late = _drain_keys(sqs, url)
            if not late:
                break
            seen[q].extend(late)
        else:
            raise AssertionError(f"the {q} queue was still delivering after 10 receives; read {seen[q]!r}")
        held = _waiting(sqs, url)
        assert held == 0, f"the {q} queue still holds {held} message(s) after an empty receive"
    assert set(seen["all"]) == {"in/daily.csv", "in/weekly.csv"}, f"the in/ .csv queue received keys {seen['all']!r}"
    assert set(seen["report"]) == {"out/report.csv", "out/q4/report.csv"}, (
        f"the out/ report.csv queue received keys {seen['report']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
