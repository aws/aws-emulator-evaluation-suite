"""stop-logging-outside-home-region-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-logging-outside-home-region-rejected"
GROUP = "trail-logging"
SERVICES = ["cloudtrail"]


def _refused(call) -> tuple[str, str]:
    """``(Error.Code, Error.Message)`` of a refused call; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, and AWS answered {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``, again if a log file the trail still had in flight lands late."""
    for attempt in range(5):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 4:
                raise
        # fixed-wait: bounded backoff while a late log delivery settles
        time.sleep(2 ** attempt)


def _forget_trail(ct, trail: str) -> None:
    try:
        ct.delete_trail(Name=trail)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "TrailNotFoundException":
            raise


def _logging(ct, trail_arn: str) -> bool:
    return ct.get_trail_status(Name=trail_arn)["IsLogging"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopLogging on a single-Region trail, sent by its ARN from another Region, is refused with
    TrailNotFoundException as an unknown trail, and the trail keeps logging until StopLogging from
    its home Region stops it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html
    """
    home = ctx.region
    # Any Region but the trail's home serves as the away Region; nothing is created there.
    away ="us-west-2" if home == "us-east-1" else "us-east-1"
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    trail = ctx.unique_name("sim2real-homestop-")
    bucket = ctx.unique_name("sim2real-homestop-").lower()[:63]
    trail_arn = f"arn:{partition}:cloudtrail:{home}:{ctx.account}:trail/{trail}"

    location = {} if home == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": home}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_this_trail = {"StringEquals": {"aws:SourceArn": trail_arn}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": only_this_trail},
            {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {**only_this_trail["StringEquals"],
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))

    created = ct.create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                              TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _forget_trail(ct, trail))
    assert created["TrailARN"] == trail_arn, (
        f"CreateTrail answered a TrailARN other than {trail_arn!r}: {created['TrailARN']!r}"
    )

    ct.start_logging(Name=trail_arn)
    assert _logging(ct, trail_arn) is True, (
        "GetTrailStatus reports the trail not logging after StartLogging"
    )

    refusal = _refused(lambda: ctx.client("cloudtrail", region=away).stop_logging(Name=trail_arn))
    expected = ("TrailNotFoundException", f"Unknown trail: {trail_arn} for the user: {ctx.account}")
    assert refusal == expected, f"StopLogging from {away} answered {refusal!r}; expected {expected!r}"

    assert _logging(ct, trail_arn) is True, (
        f"the trail stopped logging after StopLogging from {away} was refused"
    )

    ct.stop_logging(Name=trail_arn)
    assert _logging(ct, trail_arn) is False, (
        "GetTrailStatus reports the trail still logging after StopLogging from its home Region"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
