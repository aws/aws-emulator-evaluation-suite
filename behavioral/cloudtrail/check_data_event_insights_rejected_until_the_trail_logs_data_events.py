"""data-event-insights-rejected-until-the-trail-logs-data-events."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "data-event-insights-rejected-until-the-trail-logs-data-events"
GROUP = "insights"
SERVICES = ["cloudtrail"]

_MANAGEMENT_INSIGHTS = [
    {"InsightType": "ApiCallRateInsight", "EventCategories": ["Management"]},
    {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Management"]},
]
_DATA_INSIGHTS = [
    {"InsightType": "ApiCallRateInsight", "EventCategories": ["Data"]},
    {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Data"]},
]


def _shape(selectors) -> list:
    """Insight selectors as a sorted list of (type, categories), independent of answer order."""
    return sorted((s["InsightType"], tuple(sorted(s.get("EventCategories", [])))) for s in selectors)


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


def _refusal(fn):
    """The (code, message) a refused call answers; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, trail_arn: str) -> str:
    """A private bucket whose policy lets CloudTrail deliver for one trail only."""
    bucket = ctx.unique_name("sim2real-ctdin-").lower()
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Insights on the Data category are refused for a trail that logs no data events and leave its
    management Insights intact; once a data event selector exists the same request is accepted.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutInsightSelectors.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ctdin-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    bucket = _log_bucket(ctx, s3, trail_arn)

    ct.create_trail(Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    # Positive control: a new trail logs management events, so management Insights are accepted.
    managed = ct.put_insight_selectors(TrailName=trail, InsightSelectors=_MANAGEMENT_INSIGHTS)
    assert _shape(managed["InsightSelectors"]) == _shape(_MANAGEMENT_INSIGHTS), (
        f"management Insights answered {managed['InsightSelectors']!r}"
    )

    selectors = ct.get_event_selectors(TrailName=trail)
    data_selected = [
        s for s in selectors.get("EventSelectors", []) if s.get("DataResources")
    ] + list(selectors.get("AdvancedEventSelectors", []))
    assert data_selected == [], f"a new trail already selects data events: {selectors!r}"

    code, message = _refusal(
        lambda: ct.put_insight_selectors(TrailName=trail, InsightSelectors=_DATA_INSIGHTS)
    )
    assert code == "InvalidParameterException", f"data Insights were refused with {code!r}"
    assert message == "Insights for data events can only be enabled for trails that log data events.", (
        f"data Insights were refused with message {message!r}"
    )

    kept = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    assert _shape(kept) == _shape(_MANAGEMENT_INSIGHTS), (
        f"after the refused request the trail holds Insight selectors {kept!r}"
    )

    object_prefix = f"arn:aws:s3:::{bucket}/watched/"
    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[
            {
                "Name": "management",
                "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
            },
            {
                "Name": "watched-objects",
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                    {"Field": "resources.ARN", "StartsWith": [object_prefix]},
                ],
            },
        ],
    )

    accepted = ct.put_insight_selectors(TrailName=trail, InsightSelectors=_DATA_INSIGHTS)
    assert _shape(accepted["InsightSelectors"]) == _shape(_DATA_INSIGHTS), (
        f"data Insights after adding a data selector answered {accepted['InsightSelectors']!r}"
    )
    stored = ct.get_insight_selectors(TrailName=trail)
    assert _shape(stored["InsightSelectors"]) == _shape(_DATA_INSIGHTS), (
        f"GetInsightSelectors read back {stored['InsightSelectors']!r}, expected {_DATA_INSIGHTS!r}"
    )
    assert stored["TrailARN"] == trail_arn, f"GetInsightSelectors named trail {stored['TrailARN']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
