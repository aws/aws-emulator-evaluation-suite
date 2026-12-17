"""insight-selector-categories-read-back-and-replaced-whole."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insight-selector-categories-read-back-and-replaced-whole"
GROUP = "insights"
SERVICES = ["cloudtrail"]


def _gone_ok(undo, *absent_codes):
    """Cleanup that runs ``undo``; only the resource's own not-found codes are swallowed."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _drain_bucket(s3, bucket):
    """Delete every object CloudTrail wrote into the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise AssertionError(f"{len(errors)} object(s) not deleted from the log bucket")
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, bucket, trail_arn):
    """A bucket whose policy lets only this one trail check the ACL and write logs."""
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReadAcl", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
            {"Sid": "PutLogs", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))


def _as_map(selectors):
    """Insights selectors as {type: sorted categories}; a repeated type fails the check."""
    out = {}
    for s in selectors:
        assert s["InsightType"] not in out, f"type {s['InsightType']!r} listed twice: {selectors!r}"
        out[s["InsightType"]] = sorted(s.get("EventCategories", []))
    return out


def _settle(read, want, budget_s=60.0):
    """Poll ``read()`` every 2 s until it equals ``want``; return the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while value != want and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a trail logging management and data events, GetInsightSelectors returns each type with
    the categories PutInsightSelectors gave it, and a later put replaces the whole set.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ct-inscat-")
    bucket = ctx.unique_name("sim2real-ct-inscat-").lower()
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    _log_bucket(ctx, s3, bucket, trail_arn)
    ct.create_trail(Name=trail, S3BucketName=bucket,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=[
        {"Name": "management", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]}]},
        {"Name": "own-bucket-objects", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{bucket}/inbox/"]}]},
    ])

    def read():
        return _as_map(ct.get_insight_selectors(TrailName=trail)["InsightSelectors"])

    first = {"ApiCallRateInsight": ["Data", "Management"], "ApiErrorRateInsight": ["Data"]}
    put = ct.put_insight_selectors(TrailName=trail, InsightSelectors=[
        {"InsightType": "ApiCallRateInsight", "EventCategories": ["Management", "Data"]},
        {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Data"]},
    ])
    assert put["TrailARN"] == trail_arn, f"put answered TrailARN {put['TrailARN']!r}"
    assert _as_map(put["InsightSelectors"]) == first, f"put echoed {put['InsightSelectors']!r}"
    got = _settle(read, first)
    assert got == first, f"GetInsightSelectors read {got!r}, expected {first!r}"

    second = {"ApiErrorRateInsight": ["Management"]}
    ct.put_insight_selectors(TrailName=trail, InsightSelectors=[
        {"InsightType": "ApiErrorRateInsight", "EventCategories": ["Management"]},
    ])
    got = _settle(read, second)
    assert got == second, f"after the second put GetInsightSelectors read {got!r}, not {second!r}"
    assert ct.get_trail(Name=trail)["Trail"]["HasInsightSelectors"] is True, (
        "GetTrail stopped reporting Insights selectors after the replacing put"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
