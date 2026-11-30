"""list-insights-metric-data-refuses-deleted-trail."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-refuses-deleted-trail"
GROUP = "telemetry"
SERVICES = ["cloudtrail"]

_METRIC = {
    "EventSource": "s3.amazonaws.com",
    "EventName": "PutObject",
    "InsightType": "ApiCallRateInsight",
}


def _refusal(fn) -> tuple[str, str | None]:
    """(Error.Code, Error.Message) of the refusal ``fn`` meets; a success raises with its body."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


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


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every object the trail delivered, so the bucket itself can be deleted."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _delivery_policy(bucket: str, account: str) -> str:
    """The bucket policy CreateTrail requires: CloudTrail may read the ACL and write log objects."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TrailReadsAcl",
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:GetBucketAcl",
                    "Resource": f"arn:aws:s3:::{bucket}",
                },
                {
                    "Sid": "TrailWritesLogs",
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:PutObject",
                    "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
                    "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
                },
            ],
        }
    )


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListInsightsMetricData scoped by TrailName answers with that trail's ARN while the trail exists,
    and once it is deleted the same request is refused with InvalidParameterException naming it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListInsightsMetricData.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-imd-logs-").lower()
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    ctx.on_cleanup(lambda b=bucket: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_delivery_policy(bucket, ctx.account))

    trail = ctx.unique_name("sim2real-imd-trail-")
    created = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda t=trail: ct.delete_trail(Name=t), "TrailNotFoundException")
    )
    trail_arn = created["TrailARN"]

    # Positive control: the name resolves to the live trail, and the answer says which one.
    scoped = ct.list_insights_metric_data(TrailName=trail, **_METRIC)
    assert scoped.get("TrailARN") == trail_arn, (
        f"TrailName-scoped answer carried TrailARN {scoped.get('TrailARN')!r}, "
        "expected the ARN CreateTrail returned"
    )
    assert scoped["EventSource"] == _METRIC["EventSource"], scoped["EventSource"]
    assert scoped["EventName"] == _METRIC["EventName"], scoped["EventName"]
    assert len(scoped["Timestamps"]) == len(scoped["Values"]), (
        f"{len(scoped['Timestamps'])} Timestamps against {len(scoped['Values'])} Values"
    )

    ct.delete_trail(Name=trail)
    gone_code, _ = _refusal(lambda: ct.get_trail(Name=trail))
    assert gone_code == "TrailNotFoundException", f"GetTrail after DeleteTrail answered {gone_code!r}"

    code, message = _refusal(lambda: ct.list_insights_metric_data(TrailName=trail, **_METRIC))
    assert code == "InvalidParameterException", f"deleted trail refused with {code!r}: {message!r}"
    assert message == f"The TrailName {trail} is not a valid trail name or ARN.", message

    # The account-scope request needs no trail and still succeeds, with no trail in its answer.
    unscoped = ct.list_insights_metric_data(**_METRIC)
    assert "TrailARN" not in unscoped, f"unscoped answer named a trail: {unscoped.get('TrailARN')!r}"
    assert unscoped["InsightType"] == _METRIC["InsightType"], unscoped["InsightType"]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
