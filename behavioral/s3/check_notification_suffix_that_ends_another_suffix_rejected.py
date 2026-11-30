"""notification-suffix-that-ends-another-suffix-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-suffix-that-ends-another-suffix-rejected"
GROUP = "notification-filters"
SERVICES = ["s3"]

_OVERLAP_MESSAGE = (
    "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the "
    "prefixes are overlapping for the same event type."
)
_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _queue(ctx, sqs, bucket_arn: str, account: str) -> str:
    """A queue that only this account's named bucket may send S3 events to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sfxq-"), tags={"sim2real": CHECK})[
        "QueueUrl"
    ]

    def drop() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE_QUEUE:
                raise

    ctx.on_cleanup(drop)
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": bucket_arn},
                    "StringEquals": {"aws:SourceAccount": account},
                },
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return arn


def _bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def drop() -> None:
        try:
            listing = s3.list_objects_v2(Bucket=name).get("Contents", [])
            for obj in listing:
                s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _rule(queue_arn: str, event: str, suffix: str, rule_id: str) -> dict:
    return {
        "Id": rule_id,
        "QueueArn": queue_arn,
        "Events": [event],
        "Filter": {"Key": {"FilterRules": [{"Name": "suffix", "Value": suffix}]}},
    }


def _stored(s3, bucket: str) -> dict:
    """{rule id: (events, suffix)} as GetBucketNotificationConfiguration reads it back."""
    rules = s3.get_bucket_notification_configuration(Bucket=bucket).get("QueueConfigurations", [])
    out = {}
    for r in rules:
        suffixes = [
            f["Value"] for f in r["Filter"]["Key"]["FilterRules"] if f["Name"].lower() == "suffix"
        ]
        out[r["Id"]] = (sorted(r["Events"]), suffixes)
    return out


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data"
)
def run(ctx) -> None:
    """Two queue rules for one event type whose suffixes are jpg and pg are refused as overlapping,
    leaving the stored rules intact, while jpg beside png, or pg on another event type, is accepted.
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-sfx-")

    arn_jpg = _queue(ctx, sqs, f"arn:aws:s3:::{bucket}", ctx.account)
    arn_other = _queue(ctx, sqs, f"arn:aws:s3:::{bucket}", ctx.account)
    _bucket(ctx, s3, bucket)

    created = "s3:ObjectCreated:*"
    removed = "s3:ObjectRemoved:*"

    # Legal neighbour: jpg and png cannot end one string together, so they do not overlap.
    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "QueueConfigurations": [
                _rule(arn_jpg, created, "jpg", "jpg-created"),
                _rule(arn_other, created, "png", "png-created"),
            ]
        },
    )
    before = _stored(s3, bucket)
    assert before == {
        "jpg-created": ([created], ["jpg"]),
        "png-created": ([created], ["png"]),
    }, f"the accepted jpg/png rules read back as {before!r}"

    code, message = _refusal(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket,
            NotificationConfiguration={
                "QueueConfigurations": [
                    _rule(arn_jpg, created, "jpg", "jpg-created"),
                    _rule(arn_other, created, "pg", "pg-created"),
                ]
            },
        )
    )
    assert (code, message) == ("InvalidArgument", _OVERLAP_MESSAGE), (
        f"suffixes jpg and pg for one event type must be refused as overlapping; got {(code, message)!r}"
    )
    after = _stored(s3, bucket)
    assert after == before, (
        f"the refused configuration changed the stored rules: {before!r} -> {after!r}"
    )

    # The same suffix pair on different event types does not overlap.
    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={
            "QueueConfigurations": [
                _rule(arn_jpg, created, "jpg", "jpg-created"),
                _rule(arn_other, removed, "pg", "pg-removed"),
            ]
        },
    )
    final = _stored(s3, bucket)
    assert final == {
        "jpg-created": ([created], ["jpg"]),
        "pg-removed": ([removed], ["pg"]),
    }, f"jpg on ObjectCreated beside pg on ObjectRemoved read back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
