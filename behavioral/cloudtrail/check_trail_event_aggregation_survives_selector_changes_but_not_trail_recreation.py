"""trail-event-aggregation-survives-selector-changes-but-not-trail-recreation."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-event-aggregation-survives-selector-changes-but-not-trail-recreation"
GROUP = "event-configuration"
SERVICES = ["cloudtrail", "s3"]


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


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object CloudTrail wrote into the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3, bucket: str, trail: str) -> None:
    """A bucket whose policy lets only this trail check its ACL and write logs."""
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    source = {"aws:SourceArn": f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"}
    statements = [
        {
            "Sid": "TrailReadsAcl",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": source},
        },
        {
            "Sid": "TrailWritesLogs",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {
                "StringEquals": {**source, "s3:x-amz-acl": "bucket-owner-full-control"}
            },
        },
    ]
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements})
    )


def _new_trail(ctx, ct, trail: str, bucket: str) -> None:
    ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))


def _aggregation(ct, trail: str) -> list:
    return ct.get_event_configuration(TrailName=trail)["AggregationConfigurations"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A trail's event aggregation setting stores each template once, is kept when the trail's
    event selectors are replaced either way, and is not inherited by a new trail of the same name.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventConfiguration.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ctagg-")
    trail = ctx.unique_name("sim2real-ctagg-")
    _log_bucket(ctx, s3, bucket, trail)
    _new_trail(ctx, ct, trail, bucket)

    initial = _aggregation(ct, trail)
    assert initial == [], f"a new trail should aggregate nothing, read {initial!r}"

    stored = [{"EventCategory": "Data", "Templates": ["USER_ACTIONS"]}]
    put = ct.put_event_configuration(
        TrailName=trail,
        AggregationConfigurations=[
            {"EventCategory": "Data", "Templates": ["USER_ACTIONS", "USER_ACTIONS"]}
        ],
    )
    assert put["AggregationConfigurations"] == stored, (
        f"a template named twice should be stored once, the put answered "
        f"{put['AggregationConfigurations']!r}"
    )
    after_put = _aggregation(ct, trail)
    assert after_put == stored, f"read back {after_put!r} after the put, expected {stored!r}"

    data_selectors = [
        {
            "Name": "own-bucket-objects",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{bucket}/"]},
            ],
        }
    ]
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=data_selectors)
    data_read = ct.get_event_selectors(TrailName=trail)["AdvancedEventSelectors"]
    assert [s["Name"] for s in data_read] == ["own-bucket-objects"], (
        f"after the data selector put the trail's selectors read back as "
        f"{[s['Name'] for s in data_read]!r}"
    )
    with_data = _aggregation(ct, trail)
    assert with_data == stored, (
        f"adding data event selectors changed the aggregation setting to {with_data!r}"
    )

    management_only = [
        {
            "Name": "management-only",
            "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
        }
    ]
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=management_only)
    selectors = ct.get_event_selectors(TrailName=trail)["AdvancedEventSelectors"]
    assert [s["Name"] for s in selectors] == ["management-only"], (
        f"the trail's selectors read back as {[s['Name'] for s in selectors]!r}"
    )
    without_data = _aggregation(ct, trail)
    assert without_data == stored, (
        f"removing every data event selector changed the aggregation setting to {without_data!r}"
    )

    ct.delete_trail(Name=trail)
    listed = ct.describe_trails(trailNameList=[trail])["trailList"]
    assert listed == [], f"the deleted trail still describes as {len(listed)} trail(s)"

    _new_trail(ctx, ct, trail, bucket)
    reborn = _aggregation(ct, trail)
    assert reborn == [], (
        f"a trail re-created under the deleted trail's name inherited aggregation {reborn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
