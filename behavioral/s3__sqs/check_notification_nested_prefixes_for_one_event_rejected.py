"""notification-nested-prefixes-for-one-event-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-nested-prefixes-for-one-event-rejected"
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
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _queue_rule(rule_id: str, queue_arn: str, event: str, prefix: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": queue_arn,
        "Events": [event],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": prefix}]}},
    }


def _put_first_config(ctx, s3, bucket: str, rules: list) -> None:
    """Install the first configuration, waiting out the queue policy reaching S3's validation."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    delay = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": rules}
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            unvalidated = err.get("Message", "").startswith("Unable to validate")
            if err["Code"] != "InvalidArgument" or not unvalidated or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("the queue destination never passed S3's validation")


def _stored_rules(s3, bucket: str) -> dict:
    got = s3.get_bucket_notification_configuration(Bucket=bucket)
    out = {}
    for rule in got.get("QueueConfigurations", []):
        prefixes = [r["Value"] for r in rule["Filter"]["Key"]["FilterRules"] if r["Name"] == "Prefix"]
        out[rule["Id"]] = (tuple(rule["Events"]), tuple(prefixes))
    return out


def _drain(sqs, url: str, seen: list) -> int:
    """Append (eventName, configurationId, key) of each S3 record received, deleting every message
    (test events carry no records); return how many messages arrived."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    messages = got.get("Messages", [])
    for msg in messages:
        body = json.loads(msg["Body"])
        for rec in body.get("Records", []):
            seen.append((rec["eventName"], rec["s3"]["configurationId"], rec["s3"]["object"]["key"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return len(messages)


def _queue_is_empty(sqs, url: str) -> bool:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return attrs["ApproximateNumberOfMessages"] == "0" and attrs["ApproximateNumberOfMessagesNotVisible"] == "0"


def _records_for(ctx, sqs, url: str, keys: set) -> list:
    """Every record delivered for the writes: polled until each key has one, then drained for three
    times that delivery latency, so a later delivery to another rule is caught, until the queue holds
    nothing visible or in flight and a final receive comes back empty."""
    started = time.monotonic()
    deadline = started + _wait_budget(ctx, 120.0)
    seen: list = []
    while not keys <= {key for _, _, key in seen}:
        if time.monotonic() > deadline:
            raise AssertionError(f"no event arrived for {sorted(keys - {k for _, _, k in seen})!r}; saw {seen!r}")
        _drain(sqs, url, seen)
    # Calibrated window: no further delivery within 3x the latency this run measured (10 s floor).
    hold_until = time.monotonic() + _wait_budget(ctx, max(10.0, 3.0 * (time.monotonic() - started)))
    while time.monotonic() < hold_until:
        _drain(sqs, url, seen)
    quiet_by = time.monotonic() + _wait_budget(ctx, 60.0)
    while not _queue_is_empty(sqs, url):
        if time.monotonic() > quiet_by:
            raise AssertionError(f"the queue still reports messages after the hold; records {seen!r}")
        _drain(sqs, url, seen)
    assert _drain(sqs, url, seen) == 0, f"a receive after the queue read empty returned a message; {seen!r}"
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Two rules for one event type whose prefixes nest (a key can begin with both) are refused,
    leaving the prior configuration routing; the same rules with disjoint prefixes are accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-nested-")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-nested-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    partition = queue_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": bucket_arn},
                          "StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})

    create = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; every other Region requires it.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    event = "s3:ObjectCreated:*"
    outer = _queue_rule("outer-photos", queue_arn, event, "photos/")
    _put_first_config(ctx, s3, bucket, [outer])

    inner = _queue_rule("inner-photos", queue_arn, event, "photos/2024/")
    err = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [outer, inner]}))
    got = (err["Code"], err.get("Message"))
    assert got == ("InvalidArgument", _OVERLAP_MESSAGE), (
        f"rules on prefixes photos/ and photos/2024/ for {event} answered {err!r}, "
        f"expected InvalidArgument with {_OVERLAP_MESSAGE!r}"
    )

    stored = _stored_rules(s3, bucket)
    assert stored == {"outer-photos": ((event,), ("photos/",))}, (
        f"after the refused put the stored rules are {stored!r}, expected only outer-photos"
    )

    sibling = _queue_rule("sibling-logs", queue_arn, event, "logs/")
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [outer, sibling]})
    stored = _stored_rules(s3, bucket)
    assert stored == {"outer-photos": ((event,), ("photos/",)),
                      "sibling-logs": ((event,), ("logs/",))}, (
        f"the disjoint-prefix configuration was stored as {stored!r}"
    )

    nested_key = "photos/2024/beach.txt"
    logs_key = "logs/app.txt"
    s3.put_object(Bucket=bucket, Key=nested_key, Body=b"nested")
    s3.put_object(Bucket=bucket, Key=logs_key, Body=b"log line")
    seen = _records_for(ctx, sqs, queue_url, {nested_key, logs_key})
    routed = {key: sorted({cid for _, cid, k in seen if k == key}) for key in (nested_key, logs_key)}
    assert routed == {nested_key: ["outer-photos"], logs_key: ["sibling-logs"]}, (
        f"events were routed as {routed!r}; the nested key belongs to outer-photos alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
