"""describe-trails-item-agrees-with-get-trail."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-trails-item-agrees-with-get-trail"
GROUP = "trail-config"
SERVICES = ["cloudtrail"]

# The key prefix the trail writes under; the bucket policy grants writes only beneath it.
_PREFIX = "ledger/archive"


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
    """A bucket whose policy lets only this one trail check the ACL and write under the prefix."""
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
             "Resource": f"arn:aws:s3:::{bucket}/{_PREFIX}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))


def _described(ct, ref):
    """The single DescribeTrails item for ``ref`` (a name or an ARN), without shadow trails."""
    items = ct.describe_trails(trailNameList=[ref], includeShadowTrails=False)["trailList"]
    assert len(items) == 1, f"DescribeTrails for one trail returned {len(items)} item(s)"
    return items[0]


def _settle(read, done, budget_s=60.0):
    """Poll ``read()`` every 2 s until ``done(value)``; return the last value read."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value) and time.monotonic() < deadline:
        time.sleep(2)
        value = read()
    return value


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTrails, by name and by ARN, returns for a trail the same members and values as
    GetTrail, including the summary flags its event and Insights selectors set.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ct-dsc-")
    bucket = ctx.unique_name("sim2real-ct-dsc-").lower()
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    _log_bucket(ctx, s3, bucket, trail_arn)
    ct.create_trail(
        Name=trail, S3BucketName=bucket, S3KeyPrefix=_PREFIX,
        IncludeGlobalServiceEvents=False, EnableLogFileValidation=True,
        TagsList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    ct.put_event_selectors(TrailName=trail, EventSelectors=[
        {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True},
    ])
    ct.put_insight_selectors(TrailName=trail, InsightSelectors=[
        {"InsightType": "ApiErrorRateInsight"},
    ])

    configured = {
        "Name": trail, "TrailARN": trail_arn, "HomeRegion": ctx.region,
        "S3BucketName": bucket, "S3KeyPrefix": _PREFIX,
        "IncludeGlobalServiceEvents": False, "IsMultiRegionTrail": False,
        "IsOrganizationTrail": False, "LogFileValidationEnabled": True,
        "HasCustomEventSelectors": True, "HasInsightSelectors": True,
    }

    def settled(item):
        return all(item.get(k) == v for k, v in configured.items())

    got = _settle(lambda: ct.get_trail(Name=trail)["Trail"], settled)
    drift = {k: got.get(k) for k, v in configured.items() if got.get(k) != v}
    assert not drift, f"GetTrail differs from the configuration on {drift!r}"

    by_name = _settle(lambda: _described(ct, trail), settled)
    by_arn = _settle(lambda: _described(ct, trail_arn), settled)
    for label, item in (("by name", by_name), ("by ARN", by_arn)):
        assert set(item) == set(got), (
            f"DescribeTrails {label} has members {sorted(item)!r}, GetTrail {sorted(got)!r}"
        )
        differ = {k: (item[k], got[k]) for k in got if item[k] != got[k]}
        assert not differ, f"DescribeTrails {label} and GetTrail disagree on {differ!r}"
    absent = [k for k in ("KmsKeyId", "SnsTopicARN", "SnsTopicName", "CloudWatchLogsLogGroupArn")
              if k in got]
    assert not absent, f"members the trail never configured were returned: {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
