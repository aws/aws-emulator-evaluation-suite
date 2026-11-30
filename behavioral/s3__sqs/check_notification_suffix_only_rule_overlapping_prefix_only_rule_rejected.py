"""notification-suffix-only-rule-overlapping-prefix-only-rule-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-suffix-only-rule-overlapping-prefix-only-rule-rejected"
GROUP = "notification-filters"
SERVICES = ["s3", "sqs"]

_AMBIGUOUS = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type."
)


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, inside what the runner leaves, never below 5."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The Error block ``fn`` is answered with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the configuration was expected to be refused but was accepted: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _rule(rule_id: str, arn: str, **filters: str) -> dict:
    """A queue rule on object creation filtered by the given prefix and/or suffix."""
    rules = [{"Name": name, "Value": value} for name, value in filters.items()]
    return {"Id": rule_id, "QueueArn": arn, "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": rules}}}


def _configure(ctx, s3, bucket: str, rules: list) -> None:
    """The first notification put, retried only while S3 cannot yet validate the queue policy."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    backoff = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": rules})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] == "InvalidArgument" and err.get("Message", "").startswith(
                "Unable to validate")
            if not pending or time.monotonic() > deadline:
                raise
        time.sleep(backoff)
        backoff = min(backoff * 2, 8.0)
    raise AssertionError("the queue destination was never validated by S3")


def _filters(s3, bucket: str) -> dict:
    """Id -> sorted (name, value) filter rules of each stored queue rule."""
    cfg = s3.get_bucket_notification_configuration(Bucket=bucket)
    return {
        rule["Id"]: sorted((f["Name"], f["Value"]) for f in rule["Filter"]["Key"]["FilterRules"])
        for rule in cfg.get("QueueConfigurations", [])
    }


def _take(sqs, url: str, by_key: dict) -> int:
    """Receive once, folding each record's configurationId into ``by_key`` and deleting the
    messages; returns how many messages came back."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    messages = got.get("Messages", [])
    for msg in messages:
        for rec in json.loads(msg["Body"]).get("Records", []):
            by_key.setdefault(rec["s3"]["object"]["key"], set()).add(rec["s3"]["configurationId"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return len(messages)


def _queue_drained(sqs, url: str) -> bool:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return (attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]) == ("0", "0")


def _deliveries(ctx, sqs, url: str, keys: set) -> dict:
    """Key -> set of configurationIds that announced its creation: polled until every key has one,
    kept open for three times that latency to catch a late delivery to the other rule, and closed
    only when the queue counts no message and a last receive returns none."""
    started = time.monotonic()
    deadline = started + _wait_budget(ctx, 120.0)
    by_key: dict = {}
    while not keys <= set(by_key):
        if time.monotonic() > deadline:
            raise AssertionError(f"no creation event for {sorted(keys - set(by_key))!r}; got {by_key!r}")
        _take(sqs, url, by_key)
    # Calibrated window: no further delivery within 3x the latency this run measured (10 s floor).
    open_until = time.monotonic() + _wait_budget(ctx, max(10.0, 3.0 * (time.monotonic() - started)))
    while time.monotonic() < open_until:
        _take(sqs, url, by_key)
    empty_by = time.monotonic() + _wait_budget(ctx, 60.0)
    while not _queue_drained(sqs, url):
        if time.monotonic() > empty_by:
            raise AssertionError(f"the queue still counts messages after the window; got {by_key!r}")
        _take(sqs, url, by_key)
    assert _take(sqs, url, by_key) == 0, f"a last receive on the emptied queue returned a message; got {by_key!r}"
    return by_key


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A prefix-only rule matches any suffix and a suffix-only rule any prefix, so the two overlap on
    one event type and are refused; giving the suffix rule a disjoint prefix makes them coexist.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-sfxonly-")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sfxonly-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {
                "ArnEquals": {"aws:SourceArn": f"arn:{arn.split(':')[1]}:s3:::{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    })})

    request = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; every other Region requires it.
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    reports = _rule("reports", arn, prefix="reports/")
    _configure(ctx, s3, bucket, [reports])

    csv_anywhere = _rule("csv", arn, suffix=".csv")
    err = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [reports, csv_anywhere]}))
    assert (err["Code"], err.get("Message")) == ("InvalidArgument", _AMBIGUOUS), (
        f"a suffix .csv rule beside a prefix reports/ rule answered {err!r}, "
        f"expected InvalidArgument with {_AMBIGUOUS!r}"
    )
    stored = _filters(s3, bucket)
    assert stored == {"reports": [("Prefix", "reports/")]}, (
        f"the refused put left the stored rules as {stored!r}"
    )

    csv_exports = _rule("csv", arn, prefix="exports/", suffix=".csv")
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [reports, csv_exports]})
    stored = _filters(s3, bucket)
    assert stored == {"reports": [("Prefix", "reports/")],
                      "csv": [("Prefix", "exports/"), ("Suffix", ".csv")]}, (
        f"the disjoint-prefix pair was stored as {stored!r}"
    )

    report_csv = "reports/q1.csv"
    export_csv = "exports/q1.csv"
    for key in (report_csv, export_csv):
        s3.put_object(Bucket=bucket, Key=key, Body=b"a,b\n1,2\n")
    routed = _deliveries(ctx, sqs, url, {report_csv, export_csv})
    assert routed == {report_csv: {"reports"}, export_csv: {"csv"}}, (
        f"creation events were routed as {routed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
