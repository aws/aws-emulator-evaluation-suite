"""queue-notification-padded-event-name-and-empty-filter-rules-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-notification-padded-event-name-and-empty-filter-rules-rejected"
GROUP = "notifications"
SERVICES = ["s3"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_CONFIG_ID = "inbound-created"


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _queue_config(queue_arn: str, events: list, key_filter: dict) -> dict:
    return {"QueueConfigurations": [{
        "Id": _CONFIG_ID, "QueueArn": queue_arn, "Events": events,
        "Filter": {"Key": key_filter},
    }]}


def _stored(s3, bucket: str) -> list:
    got = s3.get_bucket_notification_configuration(Bucket=bucket)
    return got.get("QueueConfigurations", [])


def _until_accepted(ctx, put) -> None:
    """``put()`` once S3 can deliver its test message under the queue policy just set."""
    deadline = time.monotonic() + max(10.0, min(90.0, (ctx.time_left() or 300.0) - 120.0))
    for attempt in range(10):
        try:
            put()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 10.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A queue notification whose event name carries a trailing space, or whose key filter holds
    no rules, is refused and leaves the stored queue configuration exactly as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-event-types-and-destinations.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-ntfpad-")[:63].lower()
    args = {"Bucket": bucket}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})

    queue = ctx.unique_name("sim2real-ntfpad-q-")[:80]
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue}", (
        f"the queue ARN did not have the documented form: {queue_arn!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                      "StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    prefix_only = {"FilterRules": [{"Name": "prefix", "Value": "inbound/"}]}
    _until_accepted(ctx, lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration=_queue_config(queue_arn, ["s3:ObjectCreated:*"], prefix_only)))
    ctx.on_cleanup(_teardown(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}), "NoSuchBucket"))
    baseline = _stored(s3, bucket)
    assert len(baseline) == 1, f"expected the one queue configuration stored, got {baseline!r}"
    kept = baseline[0]
    assert kept["Id"] == _CONFIG_ID and kept["QueueArn"] == queue_arn, (
        f"the stored queue configuration was {kept!r}"
    )
    assert kept["Events"] == ["s3:ObjectCreated:*"], f"the stored Events were {kept['Events']!r}"
    # S3 stores the rule name capitalised, whatever case it was sent in.
    want_filter = {"Key": {"FilterRules": [{"Name": "Prefix", "Value": "inbound/"}]}}
    assert kept["Filter"] == want_filter, f"the stored Filter was {kept['Filter']!r}"

    got = _refused(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration=_queue_config(queue_arn, ["s3:ObjectCreated:* "], prefix_only)))
    assert got == ("InvalidArgument", "The event is not supported for notifications"), (
        f"the event name 's3:ObjectCreated:* ' answered {got!r}"
    )
    after = _stored(s3, bucket)
    assert after == baseline, f"the padded-event refusal changed the stored config to {after!r}"

    got = _refused(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration=_queue_config(
            queue_arn, ["s3:ObjectCreated:*"], {"FilterRules": []})))
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"an empty FilterRules list answered {got!r}"
    after = _stored(s3, bucket)
    assert after == baseline, f"the empty-rules refusal changed the stored config to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
