"""notification-suffix-ending-another-suffix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-suffix-ending-another-suffix-rejected"
GROUP = "notification-filters"
SERVICES = ["s3", "sqs"]

_EXPECTED_MESSAGE = (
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


def _drop_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _image_rule(rule_id: str, arn: str, suffix: str) -> dict:
    """A rule for object creation under images/ ending in ``suffix``."""
    return {
        "Id": rule_id,
        "QueueArn": arn,
        "Events": ["s3:ObjectCreated:Put"],
        "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "images/"},
                                           {"Name": "suffix", "Value": suffix}]}},
    }


def _first_put(ctx, s3, bucket: str, rules: list) -> None:
    """Install the first rules, retrying only S3's not-yet-validated destination answer."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    wait = 1.0
    for _ in range(10):
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": rules})
            return
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidArgument" and err.get("Message", "").startswith(
                "Unable to validate")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError("S3 did not validate the queue destination")


def _suffixes(s3, bucket: str) -> dict:
    """Id -> stored suffix of each queue rule."""
    cfg = s3.get_bucket_notification_configuration(Bucket=bucket)
    return {
        rule["Id"]: [f["Value"] for f in rule["Filter"]["Key"]["FilterRules"] if f["Name"] == "Suffix"]
        for rule in cfg.get("QueueConfigurations", [])
    }


def _pull(sqs, url: str, found: dict) -> int:
    """One receive whose records add their configurationId under their key in ``found``; the
    messages are deleted and their number returned."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    messages = got.get("Messages", [])
    for msg in messages:
        for rec in json.loads(msg["Body"]).get("Records", []):
            found.setdefault(rec["s3"]["object"]["key"], set()).add(rec["s3"]["configurationId"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return len(messages)


def _counts_zero(sqs, url: str) -> bool:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return all(attrs[name] == "0" for name in attrs)


def _announced(ctx, sqs, url: str, keys: set) -> dict:
    """Key -> configurationIds of the Put events seen for it: polled until every key has one, then
    still received for three times that latency so a second rule's late event is seen, ending when
    the queue counts nothing waiting or in flight and a further receive is empty."""
    started = time.monotonic()
    deadline = started + _wait_budget(ctx, 120.0)
    found: dict = {}
    while not keys <= set(found):
        if time.monotonic() > deadline:
            raise AssertionError(f"keys {sorted(keys - set(found))!r} produced no event; got {found!r}")
        _pull(sqs, url, found)
    # Calibrated window: no further delivery within 3x the latency this run measured (10 s floor).
    listen_until = time.monotonic() + _wait_budget(ctx, max(10.0, 3.0 * (time.monotonic() - started)))
    while time.monotonic() < listen_until:
        _pull(sqs, url, found)
    zero_by = time.monotonic() + _wait_budget(ctx, 60.0)
    while not _counts_zero(sqs, url):
        if time.monotonic() > zero_by:
            raise AssertionError(f"the queue still counts messages after the window; got {found!r}")
        _pull(sqs, url, found)
    assert _pull(sqs, url, found) == 0, f"a receive once the queue counted zero returned a message; got {found!r}"
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Under one prefix and event type, suffixes jpg and pg overlap (a key can end with both) and are
    refused; the disjoint suffixes .jpg and .png are accepted and each routes its own keys.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-suffixes-")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-suffixes-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": f"arn:{arn.split(':')[1]}:s3:::{bucket}"},
                      "StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [grant]})})

    spec = {"Bucket": bucket}
    # us-east-1 refuses an explicit LocationConstraint; every other Region requires it.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    jpg = _image_rule("jpg", arn, "jpg")
    _first_put(ctx, s3, bucket, [jpg])

    pg = _image_rule("pg", arn, "pg")
    err = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [jpg, pg]}))
    assert (err["Code"], err.get("Message")) == ("InvalidArgument", _EXPECTED_MESSAGE), (
        f"suffixes jpg and pg under images/ answered {err!r}, "
        f"expected InvalidArgument with {_EXPECTED_MESSAGE!r}"
    )
    stored = _suffixes(s3, bucket)
    assert stored == {"jpg": ["jpg"]}, f"the refused put left the stored suffixes as {stored!r}"

    dot_jpg = _image_rule("jpg", arn, ".jpg")
    dot_png = _image_rule("png", arn, ".png")
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [dot_jpg, dot_png]})
    stored = _suffixes(s3, bucket)
    assert stored == {"jpg": [".jpg"], "png": [".png"]}, (
        f"the disjoint-suffix pair was stored as {stored!r}"
    )

    jpg_key = "images/cat.jpg"
    png_key = "images/cat.png"
    s3.put_object(Bucket=bucket, Key=jpg_key, Body=b"\xff\xd8\xff")
    s3.put_object(Bucket=bucket, Key=png_key, Body=b"\x89PNG")
    routed = _announced(ctx, sqs, url, {jpg_key, png_key})
    assert routed == {jpg_key: {"jpg"}, png_key: {"png"}}, f"Put events were routed as {routed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
