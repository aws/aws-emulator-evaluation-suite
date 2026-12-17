"""data-insights-on-trail-without-data-events-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-insights-on-trail-without-data-events-rejected"
GROUP = "insights"
SERVICES = ["cloudtrail"]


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


def _refused(fn):
    """(Error.Code, Error.Message) of a call AWS refuses; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _trail_bucket(ctx, s3, partition: str, bucket: str, trail: str) -> None:
    """A log bucket CloudTrail may write to on behalf of ``trail`` alone."""
    spec = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    writer = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CheckAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:{partition}:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": writer}},
            },
            {
                "Sid": "Deliver",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {"StringEquals": {
                    "aws:SourceArn": writer,
                    "s3:x-amz-acl": "bucket-owner-full-control",
                }},
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Insights on data events is refused for a trail that logs no data events and leaves Insights
    off; once the trail selects data events the identical request is accepted and stored.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-ctdin-")
    bucket = ctx.unique_name("sim2real-ctdin-").lower()
    _trail_bucket(ctx, s3, partition, bucket, trail)

    trail_arn = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert trail_arn == f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", trail_arn

    data_insight = [{"InsightType": "ApiCallRateInsight", "EventCategories": ["Data"]}]
    management_only = [{"Name": "management", "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]},
    ]}]
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=management_only)

    code, message = _refused(
        lambda: ct.put_insight_selectors(TrailName=trail, InsightSelectors=data_insight)
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Insights for data events can only be enabled for trails that log data events.",
    ), (code, message)

    off_code, off_message = _refused(lambda: ct.get_insight_selectors(TrailName=trail))
    assert (off_code, off_message) == (
        "InsightNotEnabledException",
        f"Trail {trail_arn} does not have Insights enabled. Edit the trail settings to enable "
        "Insights, and then try the operation again.",
    ), f"the refused request must leave Insights off, read back {(off_code, off_message)!r}"

    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=management_only + [{"Name": "own-objects", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": [f"arn:{partition}:s3:::{bucket}/"]},
        ]}],
    )

    ct.put_insight_selectors(TrailName=trail, InsightSelectors=data_insight)
    stored = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    assert stored == data_insight, f"the accepted request must be stored as sent, read back {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
