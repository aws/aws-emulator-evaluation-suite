"""insight-selectors-take-both-types-and-a-later-put-replaces-them."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "insight-selectors-take-both-types-and-a-later-put-replaces-them"
GROUP = "insights"
SERVICES = ["cloudtrail"]

_EVERY_PAIRING = [
    {"InsightType": "ApiCallRateInsight", "EventCategories": ["Management", "Data"]},
    {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Management", "Data"]},
]
_ERROR_RATE_ONLY = [{"InsightType": "ApiErrorRateInsight", "EventCategories": ["Management"]}]


def _pairs(selectors) -> set:
    """Each (InsightType, EventCategory) pair the selectors enable."""
    return {(s["InsightType"], c) for s in selectors for c in s.get("EventCategories", [])}


def _teardown(undo, *not_found: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, trail_arn: str) -> str:
    """A private bucket whose policy lets CloudTrail deliver for one trail only."""
    bucket = ctx.unique_name("sim2real-ctins-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"aws:SourceArn": trail_arn}
    statements = [
        {
            "Sid": "AclRead",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": only_this_trail},
        },
        {
            "Sid": "LogWrite",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {
                "StringEquals": {**only_this_trail, "s3:x-amz-acl": "bucket-owner-full-control"}
            },
        },
    ]
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements})
    )
    return bucket


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A trail logging management and data events takes both Insights types on both categories,
    and a later PutInsightSelectors replaces the whole set rather than merging into it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/insights-events-CLI-enable.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ctins-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    bucket = _log_bucket(ctx, s3, trail_arn)

    ct.create_trail(Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[
            {
                "Name": "management",
                "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
            },
            {
                "Name": "tracked-objects",
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                    {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{bucket}/tracked/"]},
                ],
            },
        ],
    )

    wanted = _pairs(_EVERY_PAIRING)
    put_all = ct.put_insight_selectors(TrailName=trail, InsightSelectors=_EVERY_PAIRING)
    assert put_all["TrailARN"] == trail_arn, f"PutInsightSelectors named {put_all['TrailARN']!r}"
    assert _pairs(put_all["InsightSelectors"]) == wanted, (
        f"PutInsightSelectors answered {put_all['InsightSelectors']!r}"
    )
    read_all = ct.get_insight_selectors(TrailName=trail)
    assert _pairs(read_all["InsightSelectors"]) == wanted, (
        f"GetInsightSelectors read back {read_all['InsightSelectors']!r}, expected pairs {sorted(wanted)!r}"
    )
    assert sorted(s["InsightType"] for s in read_all["InsightSelectors"]) == [
        "ApiCallRateInsight",
        "ApiErrorRateInsight",
    ], f"each Insights type should be listed once: {read_all['InsightSelectors']!r}"

    ct.put_insight_selectors(TrailName=trail, InsightSelectors=_ERROR_RATE_ONLY)
    replaced = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    assert _pairs(replaced) == {("ApiErrorRateInsight", "Management")}, (
        f"after replacing with error-rate Insights on management events the trail holds {replaced!r}"
    )

    # The trail's own event selectors are untouched by Insights changes.
    advanced = ct.get_event_selectors(TrailName=trail).get("AdvancedEventSelectors", [])
    assert sorted(s["Name"] for s in advanced) == ["management", "tracked-objects"], (
        f"the trail's advanced event selectors became {advanced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
