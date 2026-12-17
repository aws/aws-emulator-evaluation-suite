"""list-insights-data-max-results-above-fifty-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-data-max-results-above-fifty-rejected"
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


def _refusal(fn):
    """(Error.Code, Error.Message) of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket_for_trail(ctx, s3, partition: str, bucket: str, trail: str) -> None:
    """Make ``bucket`` and grant CloudTrail delivery into it for ``trail`` only."""
    args = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    statements = [
        {
            "Sid": "AclRead",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:{partition}:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
        },
        {
            "Sid": "LogWrite",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {"StringEquals": {
                "aws:SourceArn": trail_arn,
                "s3:x-amz-acl": "bucket-owner-full-control",
            }},
        },
    ]
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements})
    )


def _page(ct, trail_arn: str, limit: int) -> dict:
    """One ListInsightsData page for ``trail_arn`` with the response metadata left out."""
    page = ct.list_insights_data(InsightSource=trail_arn, DataType="InsightsEvents", MaxResults=limit)
    return {k: v for k, v in page.items() if k != "ResponseMetadata"}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ListInsightsData accepts MaxResults 50 and 1 on a trail whose Insights were just enabled,
    answering an empty Events list with no NextToken, and refuses 51, the first value past 50.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-ctmax-")
    bucket = ctx.unique_name("sim2real-ctmax-").lower()
    _bucket_for_trail(ctx, s3, partition, bucket, trail)

    trail_arn = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert trail_arn == f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", trail_arn

    ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiCallRateInsight", "EventCategories": ["Management"]}],
    )
    enabled = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    assert [s["InsightType"] for s in enabled] == ["ApiCallRateInsight"], enabled

    # Insights events need a baseline of activity first, so a trail created moments ago has none.
    for limit in (50, 1):
        page = _page(ct, trail_arn, limit)
        assert page == {"Events": []}, (
            f"MaxResults={limit} on a trail with no Insights events yet must answer only an empty "
            f"Events list and no NextToken, got {page!r}"
        )

    code, message = _refusal(
        lambda: ct.list_insights_data(InsightSource=trail_arn, DataType="InsightsEvents", MaxResults=51)
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), (code, message)

    again = _page(ct, trail_arn, 50)
    assert again == {"Events": []}, (
        f"after the refusal MaxResults=50 must still answer an empty Events list, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
