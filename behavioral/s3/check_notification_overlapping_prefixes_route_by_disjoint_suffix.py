"""notification-overlapping-prefixes-route-by-disjoint-suffix."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'notification-overlapping-prefixes-route-by-disjoint-suffix'
GROUP = 'notifications'
SERVICES = ['s3']

_EVENT = "s3:ObjectCreated:Put"
_AMBIGUOUS = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if "
    "the prefixes are overlapping for the same event type."
)
_UNVALIDATED = "Unable to validate the following destination configurations"


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _code_and_message(fn):
    """(code, message) of the refusal ``fn`` meets; raises AssertionError if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a configuration it should refuse: {reply!r}")


def _quiet_if_gone(undo, *gone):
    def step():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return step


def _queue(ctx, sqs, bucket_arn, label):
    """A queue whose policy lets only this bucket in this account send to it; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-s3route-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_quiet_if_gone(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": bucket_arn},
                      "StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _rule(rule_id, queue_arn, prefix, suffix):
    return {"Id": rule_id, "QueueArn": queue_arn, "Events": [_EVENT],
            "Filter": {"Key": {"FilterRules": [{"Name": "Prefix", "Value": prefix},
                                               {"Name": "Suffix", "Value": suffix}]}}}


def _drain(sqs, url):
    """Object keys of the event records received from ``url`` in one poll; test events dropped."""
    keys = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        body = json.loads(msg["Body"])
        keys.extend(r["s3"]["object"]["key"] for r in body.get("Records", []))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return keys


def _shape(rules):
    return sorted(
        (r["Id"], r["QueueArn"], tuple(r["Events"]),
         tuple(sorted((f["Name"].lower(), f["Value"]) for f in r["Filter"]["Key"]["FilterRules"])))
        for r in rules
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Two rules for one event type may share overlapping prefixes when their suffixes cannot both
    match; S3 then routes each upload by its prefix and suffix together, delivering a key that
    matches no rule nowhere, and an overlapping suffix is refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3, sqs = ctx.client("s3"), ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-s3route-")
    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_quiet_if_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    csv_url, csv_arn = _queue(ctx, sqs, bucket_arn, "csv")
    json_url, json_arn = _queue(ctx, sqs, bucket_arn, "json")
    accepted = [_rule("outer-csv", csv_arn, "in/", ".csv"),
                _rule("inner-json", json_arn, "in/sub/", ".json")]

    # A new queue policy can take a few seconds to be honoured by S3's destination test.
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 120))
    for attempt in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": accepted})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgument" or err.get("Message") != _UNVALIDATED:
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise AssertionError(f"S3 never validated the queue destinations: {err!r}")
            time.sleep(min(2 ** attempt, 15))

    stored = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations")
    assert _shape(stored) == _shape(accepted), f"stored queue rules are {stored!r}"

    got = _code_and_message(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [
            accepted[0], _rule("inner-csv", json_arn, "in/sub/", ".csv")]}))
    assert got == ("InvalidArgument", _AMBIGUOUS), (
        f"overlapping prefixes with an overlapping suffix gave {got!r}"
    )
    after = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations")
    assert _shape(after) == _shape(accepted), f"the refused put changed the stored rules: {after!r}"

    # in/other.csv matches only the outer rule; in/other.json has the inner rule's suffix but
    # not its prefix, so it matches no rule at all.
    csv_key, json_key = "in/sub/report.csv", "in/sub/report.json"
    outer_csv, stray_json = "in/other.csv", "in/other.json"
    for key in (csv_key, json_key, outer_csv, stray_json):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())
        ctx.on_cleanup(_quiet_if_gone(
            lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))
    want = {csv_url: {csv_key, outer_csv}, json_url: {json_key}}

    seen = {csv_url: [], json_url: []}
    start = time.monotonic()
    stop = start + max(30.0, min(180.0, _time_left(ctx) - 90))
    while not all(want[url] <= set(seen[url]) for url in seen):
        for url in seen:
            seen[url].extend(_drain(sqs, url))
        if time.monotonic() > stop:
            raise AssertionError(f"not every matching upload was delivered; received {seen!r}")
    latency = time.monotonic() - start

    # Hold both queues open for 3x the observed delivery latency so a misrouted copy shows up.
    settle = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < settle:
        for url in seen:
            seen[url].extend(_drain(sqs, url))

    # Second observable: once drained, neither queue counts a visible or in-flight message.
    counted = ("ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible")
    counts_deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 45))
    while True:
        counts = {url: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=list(counted))[
            "Attributes"] for url in seen}
        if all(c[name] == "0" for c in counts.values() for name in counted):
            break
        if time.monotonic() > counts_deadline:
            raise AssertionError(f"the queues still count messages after the drain: {counts!r}")
        time.sleep(2)
        for url in seen:
            seen[url].extend(_drain(sqs, url))

    assert set(seen[csv_url]) == want[csv_url], (
        f"the .csv rule's queue received {sorted(set(seen[csv_url]))!r}, "
        f"expected {sorted(want[csv_url])!r}"
    )
    assert set(seen[json_url]) == want[json_url], (
        f"the .json rule's queue received {sorted(set(seen[json_url]))!r}, "
        f"expected {sorted(want[json_url])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
