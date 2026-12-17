"""insight-selector-event-categories-replace-per-type."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insight-selector-event-categories-replace-per-type"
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


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, partition: str, bucket: str, trail: str) -> None:
    """Create the trail's log bucket with a delivery grant scoped to that one trail."""
    req = {"Bucket": bucket}
    # S3 refuses a LocationConstraint that names us-east-1.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    owner_trail = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:{partition}:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": owner_trail}},
            },
            {
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {"StringEquals": {
                    "s3:x-amz-acl": "bucket-owner-full-control",
                    "aws:SourceArn": owner_trail,
                }},
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(doc))


def _categories(ct, trail: str) -> dict:
    """GetInsightSelectors as {InsightType: sorted EventCategories} (None when the member is absent)."""
    selectors = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    out = {}
    for sel in selectors:
        cats = sel.get("EventCategories")
        out[sel["InsightType"]] = sorted(cats) if cats is not None else None
    return out


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Each Insights type on a trail holds its own event categories, and every PutInsightSelectors
    replaces them: naming only Data turns off Management, and no categories means Management.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    trail = ctx.unique_name("sim2real-ctcat-")
    bucket = ctx.unique_name("sim2real-ctcat-").lower()
    _log_bucket(ctx, s3, partition, bucket, trail)

    arn = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert arn == f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", arn

    # Insights on data events need the trail to log data events; these are only its own bucket's.
    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[
            {"Name": "management", "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Management"]},
            ]},
            {"Name": "own-objects", "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": [f"arn:{partition}:s3:::{bucket}/"]},
            ]},
        ],
    )

    ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[
            {"InsightType": "ApiCallRateInsight", "EventCategories": ["Management", "Data"]},
            {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Data"]},
        ],
    )
    both = _categories(ct, trail)
    assert both == {
        "ApiCallRateInsight": ["Data", "Management"],
        "ApiErrorRateInsight": ["Data"],
    }, f"each type must keep the categories it was given, read back {both!r}"

    ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiCallRateInsight", "EventCategories": ["Data"]}],
    )
    data_only = _categories(ct, trail)
    assert data_only == {"ApiCallRateInsight": ["Data"]}, (
        f"naming only Data must replace Management and drop the unnamed type, read back {data_only!r}"
    )

    ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiErrorRateInsight"}],
    )
    defaulted = _categories(ct, trail)
    assert defaulted == {"ApiErrorRateInsight": ["Management"]}, (
        f"a type with no categories must default to Management, read back {defaulted!r}"
    )

    status = ct.get_trail(Name=trail)["Trail"]
    assert status.get("HasInsightSelectors") is True, (
        f"the trail must report Insights selectors, got {status.get('HasInsightSelectors')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
