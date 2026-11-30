"""notification-unfiltered-rule-overlapping-prefixed-rule-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-unfiltered-rule-overlapping-prefixed-rule-rejected"
GROUP = "notification-filters"
SERVICES = ["s3", "sqs"]

_OVERLAP_MESSAGE = (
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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _owned_queue(ctx, sqs, bucket: str) -> tuple:
    """A queue only this bucket may send to; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-unfiltered-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    source = f"arn:{arn.split(':')[1]}:s3:::{bucket}"
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": source},
                      "StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    return url, arn


def _install(ctx, s3, bucket: str, rules: list) -> None:
    """PutBucketNotificationConfiguration, retried only while the new queue policy is not yet seen."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": rules})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidArgument"
                    or not err.get("Message", "").startswith("Unable to validate")
                    or time.monotonic() > deadline):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("S3 never validated the queue destination")


def _rules_by_id(s3, bucket: str) -> dict:
    """Id -> (events, filter rules as (name, value)) of the stored queue configurations."""
    cfg = s3.get_bucket_notification_configuration(Bucket=bucket)
    out = {}
    for rule in cfg.get("QueueConfigurations", []):
        filters = rule["Filter"]["Key"]["FilterRules"] if "Filter" in rule else []
        out[rule["Id"]] = (tuple(rule["Events"]), tuple((f["Name"], f["Value"]) for f in filters))
    return out


def _receive_into(sqs, url: str, seen: list) -> int:
    """One receive: its records appended to ``seen``, its messages deleted; returns the message count."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    messages = got.get("Messages", [])
    for msg in messages:
        for rec in json.loads(msg["Body"]).get("Records", []):
            seen.append((rec["eventName"], rec["s3"]["configurationId"],
                         rec["s3"]["object"]["key"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return len(messages)


def _nothing_queued(sqs, url: str) -> bool:
    counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return set(counts.values()) == {"0"}


def _events_until(ctx, sqs, url: str, wanted: set) -> list:
    """(eventName, configurationId, key) records: polled until each (event family, key) in ``wanted``
    has arrived, then gathered on for three times that latency so a late extra delivery is kept, and
    returned once the queue counts nothing pending or in flight and one more receive is empty."""
    started = time.monotonic()
    deadline = started + _wait_budget(ctx, 120.0)
    seen: list = []
    while True:
        _receive_into(sqs, url, seen)
        have = {(name.split(":")[0], key) for name, _, key in seen}
        if wanted <= have:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"still waiting for {sorted(wanted - have)!r}; records so far {seen!r}")
    # Calibrated window: no further delivery within 3x the latency this run measured (10 s floor).
    window_end = time.monotonic() + _wait_budget(ctx, max(10.0, 3.0 * (time.monotonic() - started)))
    while time.monotonic() < window_end:
        _receive_into(sqs, url, seen)
    settle_by = time.monotonic() + _wait_budget(ctx, 60.0)
    while not _nothing_queued(sqs, url):
        if time.monotonic() > settle_by:
            raise AssertionError(f"messages are still counted on the queue after the window; records {seen!r}")
        _receive_into(sqs, url, seen)
    assert _receive_into(sqs, url, seen) == 0, (
        f"a receive after the queue counted nothing still returned a message; records {seen!r}")
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule with no key filter matches every key, so beside a prefixed rule for the same event it
    is refused as overlapping; on another event type it is accepted and fires for any key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-unfiltered-")
    queue_url, queue_arn = _owned_queue(ctx, sqs, bucket)

    params = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; every other Region requires it.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    created = "s3:ObjectCreated:*"
    invoices = {
        "Id": "invoices-created",
        "QueueArn": queue_arn,
        "Events": [created],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "invoices/"}]}},
    }
    _install(ctx, s3, bucket, [invoices])

    catch_all = {"Id": "any-key", "QueueArn": queue_arn, "Events": [created]}
    err = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [invoices, catch_all]}))
    assert (err["Code"], err.get("Message")) == ("InvalidArgument", _OVERLAP_MESSAGE), (
        f"an unfiltered {created} rule beside a prefix invoices/ rule answered {err!r}, "
        f"expected InvalidArgument with {_OVERLAP_MESSAGE!r}"
    )
    only = {"invoices-created": ((created,), (("Prefix", "invoices/"),))}
    stored = _rules_by_id(s3, bucket)
    assert stored == only, f"the refused put changed the stored rules to {stored!r}"

    removed = "s3:ObjectRemoved:*"
    catch_all_removed = {"Id": "any-key", "QueueArn": queue_arn, "Events": [removed]}
    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={"QueueConfigurations": [invoices, catch_all_removed]})
    stored = _rules_by_id(s3, bucket)
    assert stored == {**only, "any-key": ((removed,), ())}, (
        f"the unfiltered rule on {removed} was stored as {stored!r}"
    )

    invoice_key = "invoices/0001.txt"
    other_key = "misc/notes.txt"
    s3.put_object(Bucket=bucket, Key=invoice_key, Body=b"invoice")
    s3.put_object(Bucket=bucket, Key=other_key, Body=b"notes")
    s3.delete_object(Bucket=bucket, Key=invoice_key)
    s3.delete_object(Bucket=bucket, Key=other_key)
    seen = _events_until(ctx, sqs, queue_url, {
        ("ObjectCreated", invoice_key), ("ObjectRemoved", invoice_key), ("ObjectRemoved", other_key)})
    routes = sorted({(name.split(":")[0], cid, key) for name, cid, key in seen})
    assert routes == [
        ("ObjectCreated", "invoices-created", invoice_key),
        ("ObjectRemoved", "any-key", invoice_key),
        ("ObjectRemoved", "any-key", other_key),
    ], f"events were routed as {routes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
