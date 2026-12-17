"""insight-selectors-both-types-then-put-replaces-the-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insight-selectors-both-types-then-put-replaces-the-set"
GROUP = "insights"
SERVICES = ["cloudtrail"]

_BOTH = {"ApiCallRateInsight", "ApiErrorRateInsight"}


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, trail: str) -> str:
    """A private bucket whose policy lets CloudTrail deliver for ``trail`` only."""
    bucket = ctx.unique_name("sim2real-ctins-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": source}},
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceArn": source,
                    }
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return bucket


def _create_trail(ct, trail: str, bucket: str) -> dict:
    """CreateTrail, retrying while the new bucket policy is not yet visible to CloudTrail."""
    for attempt in range(8):
        try:
            return ct.create_trail(
                Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _types(selectors: list) -> set:
    return {s["InsightType"] for s in selectors}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A trail accepts both ApiCallRateInsight and ApiErrorRateInsight in one selector list, and a
    later PutInsightSelectors replaces the whole set rather than merging into it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/insights-events-CLI-enable.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ctins-")
    bucket = _log_bucket(ctx, s3, trail)
    created = _create_trail(ct, trail, bucket)
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    arn = created["TrailARN"]
    assert arn == f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}", (
        f"TrailARN has an unexpected form: {arn!r}"
    )
    # Insights selectors are removed before the trail goes, so its delete removes no live setting.
    ctx.on_cleanup(
        _teardown(
            lambda: ct.put_insight_selectors(TrailName=trail, InsightSelectors=[]),
            "TrailNotFoundException",
        )
    )

    put = ct.put_insight_selectors(
        TrailName=trail,
        InsightSelectors=[{"InsightType": "ApiCallRateInsight"}, {"InsightType": "ApiErrorRateInsight"}],
    )
    assert put["TrailARN"] == arn, f"put answered for {put['TrailARN']!r}, not the trail"
    assert _types(put["InsightSelectors"]) == _BOTH and len(put["InsightSelectors"]) == 2, (
        f"put echoed {put['InsightSelectors']!r}, expected both insight types once each"
    )

    read = ct.get_insight_selectors(TrailName=arn)
    assert read["TrailARN"] == arn, f"read answered for {read['TrailARN']!r}, not the trail"
    assert _types(read["InsightSelectors"]) == _BOTH and len(read["InsightSelectors"]) == 2, (
        f"GetInsightSelectors read {read['InsightSelectors']!r}, expected both insight types"
    )
    flagged = ct.get_trail(Name=trail)["Trail"]
    assert flagged["HasInsightSelectors"] is True, (
        f"HasInsightSelectors is {flagged.get('HasInsightSelectors')!r} with two selectors set"
    )

    narrowed = ct.put_insight_selectors(
        TrailName=trail, InsightSelectors=[{"InsightType": "ApiErrorRateInsight"}]
    )
    assert _types(narrowed["InsightSelectors"]) == {"ApiErrorRateInsight"}, (
        f"second put echoed {narrowed['InsightSelectors']!r}, expected only ApiErrorRateInsight"
    )
    reread = ct.get_insight_selectors(TrailName=trail)["InsightSelectors"]
    assert [s["InsightType"] for s in reread] == ["ApiErrorRateInsight"], (
        f"after a put of one type the trail holds {reread!r}; the put must replace, not merge"
    )
    still_flagged = ct.get_trail(Name=trail)["Trail"]
    assert still_flagged["HasInsightSelectors"] is True, (
        f"HasInsightSelectors is {still_flagged.get('HasInsightSelectors')!r} with one selector set"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
