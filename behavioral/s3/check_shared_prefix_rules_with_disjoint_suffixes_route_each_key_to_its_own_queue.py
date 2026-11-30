"""shared-prefix-rules-with-disjoint-suffixes-route-each-key-to-its-own-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shared-prefix-rules-with-disjoint-suffixes-route-each-key-to-its-own-queue"
GROUP = "notifications"
SERVICES = ["s3"]

_PREFIX = "scans/"
_EVENT = "s3:ObjectCreated:*"


def _undo(fn, *gone: str):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _queue_for(ctx, sqs, bucket: str, label: str) -> tuple[str, str]:
    """A queue S3 may send to from ``bucket`` only; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-sfx-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _undo(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {
            "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )
    return url, arn


def _rule(rule_id: str, arn: str, suffix: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": arn,
        "Events": [_EVENT],
        "Filter": {
            "Key": {
                "FilterRules": [
                    {"Name": "prefix", "Value": _PREFIX},
                    {"Name": "suffix", "Value": suffix},
                ]
            }
        },
    }


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err.get("Code"), err.get("Message"))
    raise AssertionError("the notification configuration was accepted")


def _object_keys(sqs, url: str) -> list:
    """Object keys of the ObjectCreated records received from ``url``; test events are dropped."""
    keys = []
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get("Messages", [])
    for msg in msgs:
        body = json.loads(msg["Body"])
        for record in body.get("Records", []):
            keys.append(record["s3"]["object"]["key"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return keys


def _filters(rule: dict) -> dict:
    return {r["Name"].lower(): r["Value"] for r in rule["Filter"]["Key"]["FilterRules"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Two rules for one event type may share a prefix when their suffixes cannot both match a key:
    the configuration is stored, and each new key reaches only the queue whose suffix it ends with.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-sfx-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_undo(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    tiff_url, tiff_arn = _queue_for(ctx, sqs, bucket, "tiff")
    pdf_url, pdf_arn = _queue_for(ctx, sqs, bucket, "pdf")

    # ".tiff" and "f" both end "x.tiff", so these two rules overlap and must be refused.
    ambiguous = {"QueueConfigurations": [_rule("tiff", tiff_arn, ".tiff"), _rule("f", pdf_arn, "f")]}
    got = _refusal(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=ambiguous
        )
    )
    expected = (
        "InvalidArgument",
        "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules "
        "if the prefixes are overlapping for the same event type.",
    )
    assert got == expected, f"overlapping suffixes under one prefix were answered {got!r}"

    disjoint = {"QueueConfigurations": [_rule("tiff", tiff_arn, ".tiff"), _rule("pdf", pdf_arn, ".pdf")]}
    s3.put_bucket_notification_configuration(Bucket=bucket, NotificationConfiguration=disjoint)
    stored = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    by_id = {r["Id"]: (r["QueueArn"], r["Events"], _filters(r)) for r in stored}
    want = {
        "tiff": (tiff_arn, [_EVENT], {"prefix": _PREFIX, "suffix": ".tiff"}),
        "pdf": (pdf_arn, [_EVENT], {"prefix": _PREFIX, "suffix": ".pdf"}),
    }
    assert by_id == want, f"the stored queue rules read back as {by_id!r}"

    tiff_key, pdf_key = f"{_PREFIX}page-1.tiff", f"{_PREFIX}page-1.pdf"
    s3.put_object(Bucket=bucket, Key=tiff_key, Body=b"II*\x00")
    s3.put_object(Bucket=bucket, Key=pdf_key, Body=b"%PDF-1.7\n")

    seen = {"tiff": [], "pdf": []}
    urls = {"tiff": tiff_url, "pdf": pdf_url}
    wanted = {"tiff": tiff_key, "pdf": pdf_key}
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 90.0))
    while not all(wanted[q] in seen[q] for q in seen):
        assert time.monotonic() < deadline, f"deliveries by queue after the wait: {seen!r}"
        for q, url in urls.items():
            seen[q].extend(_object_keys(sqs, url))

    # A key routed to both queues would land within a few delivery latencies; keep reading.
    latency = time.monotonic() - start
    hold_until = time.monotonic() + min(max(10.0, 3 * latency), 60.0)
    while time.monotonic() < hold_until:
        for q, url in urls.items():
            seen[q].extend(_object_keys(sqs, url))
    assert set(seen["tiff"]) == {tiff_key}, f"the .tiff queue received keys {seen['tiff']!r}"
    assert set(seen["pdf"]) == {pdf_key}, f"the .pdf queue received keys {seen['pdf']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
