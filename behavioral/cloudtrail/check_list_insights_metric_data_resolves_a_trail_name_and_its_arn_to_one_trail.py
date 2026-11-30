"""list-insights-metric-data-resolves-a-trail-name-and-its-arn-to-one-trail."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-insights-metric-data-resolves-a-trail-name-and-its-arn-to-one-trail"
GROUP = "insights-metric-data"
SERVICES = ["cloudtrail"]


def _cleanup(undo, *gone_codes):
    """Cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _policy_for(bucket, account, trail_arn):
    """Grants CloudTrail the bucket ACL read and log write it needs for one trail."""
    svc = {"Service": "cloudtrail.amazonaws.com"}
    only_this_trail = {"aws:SourceArn": trail_arn}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": svc, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": only_this_trail}},
            {"Effect": "Allow", "Principal": svc, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": dict(only_this_trail, **{"s3:x-amz-acl": "bucket-owner-full-control"})}},
        ],
    })


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListInsightsMetricData answers a trail's name and its ARN with the same TrailARN that
    GetTrail reports, echoes the error-rate ErrorCode on that trail, and reports no TrailARN
    when no TrailName is sent.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-behav-ct-arn-")
    planned_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{name}"

    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_cleanup(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_policy(Bucket=name, Policy=_policy_for(name, ctx.account, planned_arn))
    ct.create_trail(Name=name, S3BucketName=name, TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_cleanup(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))

    trail_arn = ct.get_trail(Name=name)["Trail"]["TrailARN"]
    assert trail_arn == planned_arn, f"GetTrail reported ARN {trail_arn!r}, expected the trail's own ARN"

    query = {"EventSource": "ec2.amazonaws.com", "EventName": "CreateSecurityGroup"}
    rate = query | {"InsightType": "ApiCallRateInsight"}
    by_name = ct.list_insights_metric_data(TrailName=name, **rate)
    by_arn = ct.list_insights_metric_data(TrailName=trail_arn, **rate)
    for form, answer in (("name", by_name), ("ARN", by_arn)):
        assert answer.get("TrailARN") == trail_arn, (
            f"by {form}: TrailARN {answer.get('TrailARN')!r}, expected the ARN GetTrail reported"
        )
        echoed = {k: answer.get(k) for k in rate}
        assert echoed == rate, f"by {form}: echoed {echoed!r}, expected {rate!r}"
        assert "ErrorCode" not in answer, f"by {form}: call-rate answer carried ErrorCode {answer['ErrorCode']!r}"
        assert len(answer["Timestamps"]) == len(answer["Values"]), (
            f"by {form}: {len(answer['Timestamps'])} timestamps against {len(answer['Values'])} values"
        )

    tracked = query | {"InsightType": "ApiErrorRateInsight", "ErrorCode": "InvalidGroup.Duplicate"}
    errors = ct.list_insights_metric_data(TrailName=name, **tracked)
    assert errors.get("TrailARN") == trail_arn, f"error-rate TrailARN {errors.get('TrailARN')!r}"
    echoed = {k: errors.get(k) for k in tracked}
    assert echoed == tracked, f"error-rate answer echoed {echoed!r}, expected {tracked!r}"

    account_wide = ct.list_insights_metric_data(**rate)
    assert "TrailARN" not in account_wide, (
        f"a request without TrailName reported TrailARN of shape {account_wide['TrailARN'][:22]!r}..."
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
