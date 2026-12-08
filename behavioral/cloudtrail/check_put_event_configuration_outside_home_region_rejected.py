"""put-event-configuration-outside-home-region-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-event-configuration-outside-home-region-rejected"
GROUP = "event-configuration"
SERVICES = ["cloudtrail"]

_AGGREGATION = [{"EventCategory": "Data", "Templates": ["API_ACTIVITY"]}]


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
    """(HTTP status, Error.Code, Error.Message) of the refusal ``fn()`` raises; success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object the trail may have written, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_trail(ct, name: str) -> None:
    ct.stop_logging(Name=name)
    ct.delete_trail(Name=name)


def _trail_bucket(ctx, s3, bucket: str, trail_arn: str) -> None:
    """A bucket whose policy lets only this account's one trail write its logs."""
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"StringEquals": {"aws:SourceArn": trail_arn}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": only_this_trail,
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {
                        "aws:SourceArn": trail_arn,
                        "s3:x-amz-acl": "bucket-owner-full-control",
                    }
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trail's event configuration is changed only in the Region the trail was created in: the
    same PutEventConfiguration sent elsewhere is refused InvalidHomeRegionException and changes
    nothing, while the identical call in the home Region takes effect.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventConfiguration.html
    """
    home = ctx.region
    # Any other commercial Region serves: the trail lives in the home Region only.
    away = "us-east-1" if home != "us-east-1" else "us-west-2"
    ct = ctx.client("cloudtrail")
    ct_away = ctx.client("cloudtrail", region=away)
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-ct-home-")
    trail = ctx.unique_name("sim2real-behav-ct-home-")
    trail_arn = f"arn:aws:cloudtrail:{home}:{ctx.account}:trail/{trail}"
    _trail_bucket(ctx, s3, bucket, trail_arn)

    created = ct.create_trail(
        Name=trail,
        S3BucketName=bucket,
        IsMultiRegionTrail=False,
        TagsList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_trail(ct, trail), "TrailNotFoundException"))
    assert re.fullmatch(r"arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:\d{12}:trail/[A-Za-z0-9._-]+",
                        created["TrailARN"]), f"CreateTrail returned TrailARN {created['TrailARN']!r}"
    assert created["TrailARN"] == trail_arn, (
        f"CreateTrail returned TrailARN {created['TrailARN']!r}, expected the home-Region ARN"
    )
    assert created["IsMultiRegionTrail"] is False, (
        f"the trail was created with IsMultiRegionTrail {created['IsMultiRegionTrail']!r}"
    )

    before = ct.get_event_configuration(TrailName=trail_arn)
    assert before["AggregationConfigurations"] == [], (
        f"a new trail reads AggregationConfigurations {before['AggregationConfigurations']!r}"
    )

    got = _refusal(
        lambda: ct_away.put_event_configuration(
            TrailName=trail_arn, AggregationConfigurations=_AGGREGATION
        )
    )
    want = (
        400,
        "InvalidHomeRegionException",
        f"This operation is not supported in {away}. "
        f"Try the operation again in your home region, {home}.",
    )
    assert got == want, f"PutEventConfiguration from {away} answered {got!r}, expected {want!r}"

    after_refusal = ct.get_event_configuration(TrailName=trail_arn)
    assert after_refusal["AggregationConfigurations"] == [], (
        "the refused call changed the trail's aggregation to "
        f"{after_refusal['AggregationConfigurations']!r}"
    )

    accepted = ct.put_event_configuration(
        TrailName=trail_arn, AggregationConfigurations=_AGGREGATION
    )
    assert accepted["TrailARN"] == trail_arn, (
        f"the home-Region call answered TrailARN {accepted['TrailARN']!r}"
    )
    assert accepted["AggregationConfigurations"] == _AGGREGATION, (
        f"the home-Region call answered {accepted['AggregationConfigurations']!r}"
    )

    final = ct.get_event_configuration(TrailName=trail_arn)
    assert final["AggregationConfigurations"] == _AGGREGATION, (
        "after the home-Region call the trail reads AggregationConfigurations "
        f"{final['AggregationConfigurations']!r}, expected {_AGGREGATION!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
