"""put-event-configuration-second-aggregation-entry-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-event-configuration-second-aggregation-entry-rejected"
GROUP = "event-configuration"
SERVICES = ["cloudtrail", "s3"]

_TOO_MANY = (
    "ValidationException",
    "1 validation error detected: Value at 'aggregationConfigurations' failed to satisfy "
    "constraint: Member must have length less than or equal to 1",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_and_remove(s3, bucket: str) -> None:
    """Delete what the trail delivered (its access-check object included), then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trail holds at most one event aggregation entry: a two-entry update is refused whole,
    the stored entry stays as it was, and the first entry sent alone is then accepted.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventConfiguration.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ctaggrej-")
    trail = ctx.unique_name("sim2real-ctaggrej-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _purge_and_remove(s3, bucket), "NoSuchBucket"))
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:GetBucketAcl",
                        "Resource": f"arn:aws:s3:::{bucket}",
                        "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                        "Condition": {
                            "StringEquals": {
                                "aws:SourceArn": trail_arn,
                                "s3:x-amz-acl": "bucket-owner-full-control",
                            }
                        },
                    },
                ],
            }
        ),
    )
    ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    held = [{"EventCategory": "Data", "Templates": ["RESOURCE_ACCESS"]}]
    accepted = ct.put_event_configuration(TrailName=trail, AggregationConfigurations=held)
    assert accepted["AggregationConfigurations"] == held, (
        f"a single entry should be accepted as sent, the put answered "
        f"{accepted['AggregationConfigurations']!r}"
    )

    first = {"EventCategory": "Data", "Templates": ["API_ACTIVITY"]}
    second = {"EventCategory": "Data", "Templates": ["USER_ACTIONS"]}
    got = _rejection(
        lambda: ct.put_event_configuration(
            TrailName=trail, AggregationConfigurations=[first, second]
        )
    )
    assert got == _TOO_MANY, f"a two-entry update gave {got!r}, expected {_TOO_MANY!r}"

    kept = ct.get_event_configuration(TrailName=trail)["AggregationConfigurations"]
    assert kept == held, (
        f"after the refused update the trail aggregates {kept!r}, expected the held {held!r}"
    )

    alone = ct.put_event_configuration(TrailName=trail, AggregationConfigurations=[first])
    assert alone["AggregationConfigurations"] == [first], (
        f"the first entry sent alone answered {alone['AggregationConfigurations']!r}"
    )
    now = ct.get_event_configuration(TrailName=trail)["AggregationConfigurations"]
    assert now == [first], f"read back {now!r} after the single-entry update, expected {[first]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
