"""trail-event-configuration-max-event-size-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "trail-event-configuration-max-event-size-rejected"
GROUP = "event-configuration"
SERVICES = ["cloudtrail"]

_ACTIVITY = [{"EventCategory": "Data", "Templates": ["API_ACTIVITY"]}]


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
    bucket = ctx.unique_name("sim2real-ctmes-").lower()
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MaxEventSize is an event data store setting: a trail reports none, refuses one with
    ValidationException and keeps its configuration, and still accepts an aggregation alone.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventConfiguration.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail = ctx.unique_name("sim2real-ctmes-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    bucket = _log_bucket(ctx, s3, trail_arn)

    ct.create_trail(Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))

    fresh = ct.get_event_configuration(TrailName=trail)
    fresh.pop("ResponseMetadata", None)
    assert fresh == {"TrailARN": trail_arn, "AggregationConfigurations": []}, (
        f"a new trail's event configuration is {fresh!r}"
    )

    for size in ("Large", "Standard"):
        code, message = _refusal(
            lambda size=size: ct.put_event_configuration(TrailName=trail, MaxEventSize=size)
        )
        assert code == "ValidationException", f"MaxEventSize={size} on a trail gave {code!r}"
        assert message == "Parameter is invalid", (
            f"MaxEventSize={size} on a trail was refused with message {message!r}"
        )

    unchanged = ct.get_event_configuration(TrailName=trail)
    assert "MaxEventSize" not in unchanged, (
        f"after the refusals the trail reports MaxEventSize {unchanged['MaxEventSize']!r}"
    )
    assert unchanged.get("AggregationConfigurations") == [], (
        f"after the refusals the trail holds aggregation {unchanged.get('AggregationConfigurations')!r}"
    )

    # The legal neighbour: the same call carrying only an aggregation is accepted on the trail.
    accepted = ct.put_event_configuration(TrailName=trail, AggregationConfigurations=_ACTIVITY)
    assert accepted["TrailARN"] == trail_arn, f"PutEventConfiguration named {accepted['TrailARN']!r}"
    stored = ct.get_event_configuration(TrailName=trail)
    assert stored.get("AggregationConfigurations") == _ACTIVITY, (
        f"the trail read back aggregation {stored.get('AggregationConfigurations')!r}"
    )
    assert "MaxEventSize" not in stored, f"the trail now reports MaxEventSize {stored['MaxEventSize']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
