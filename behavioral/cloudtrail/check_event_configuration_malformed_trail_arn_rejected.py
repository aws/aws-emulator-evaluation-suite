"""event-configuration-malformed-trail-arn-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'event-configuration-malformed-trail-arn-rejected'
GROUP = 'event-configuration'
SERVICES = ['cloudtrail']

_TRAIL_ARN = re.compile(r"^arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:\d{12}:trail/[A-Za-z0-9._-]+$")
_AGGREGATION = [{"EventCategory": "Data", "Templates": ["USER_ACTIONS"]}]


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
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (
            err.get("Code"),
            err.get("Message"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _stop_then_delete_trail(ct, arn: str) -> None:
    ct.stop_logging(Name=arn)
    ct.delete_trail(Name=arn)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutEventConfiguration refuses a trail ARN of the wrong resource type or with no trail
    name with 400 CloudTrailARNInvalidException and changes nothing; the real ARN is accepted.
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-ctarn-")
    trail = ctx.unique_name("sim2real-behav-ctarn-")
    trail_arn_built = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "TrailReadsAcl",
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:GetBucketAcl",
                    "Resource": f"arn:aws:s3:::{bucket}",
                    "Condition": {"StringEquals": {"aws:SourceArn": trail_arn_built}},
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
                            "aws:SourceArn": trail_arn_built,
                        }
                    },
                },
            ],
        }),
    )

    created = ct.create_trail(
        Name=trail,
        S3BucketName=bucket,
        IsMultiRegionTrail=False,
        TagsList=[{"Key": "sim2real", "Value": CHECK}],
    )
    trail_arn = created["TrailARN"]
    ctx.on_cleanup(_teardown(lambda: _stop_then_delete_trail(ct, trail_arn), "TrailNotFoundException"))
    assert _TRAIL_ARN.match(trail_arn), f"CreateTrail returned a TrailARN of the wrong shape: {trail_arn!r}"
    assert trail_arn == trail_arn_built, (
        f"CreateTrail TrailARN {trail_arn!r} is not the trail/<name> ARN of the created trail"
    )

    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[{
            "Name": "objects-under-an-unused-prefix",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{bucket}/unused/"]},
            ],
        }],
    )

    malformed = {
        "resource type 'trails'": trail_arn.replace(":trail/", ":trails/", 1),
        "no trail name": f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail",
    }
    for form, bad_arn in malformed.items():
        code, message, status = _refusal(
            lambda arn=bad_arn: ct.put_event_configuration(
                TrailName=arn, AggregationConfigurations=_AGGREGATION
            )
        )
        assert code == "CloudTrailARNInvalidException", (
            f"a trail ARN with {form} gave {code!r}, expected CloudTrailARNInvalidException"
        )
        assert status == 400, f"a trail ARN with {form} was refused with HTTP {status!r}, expected 400"
        # Template "The ARN <sent ARN> is invalid."; the ARN carries the run's account and name.
        assert (
            isinstance(message, str)
            and message.startswith("The ARN ")
            and message.endswith(" is invalid.")
            and bad_arn in message
        ), f"a trail ARN with {form} was refused with a message off the template: {message!r}"

        untouched = ct.get_event_configuration(TrailName=trail_arn)
        assert untouched.get("AggregationConfigurations") == [], (
            f"after the refused ARN with {form} the trail holds aggregation "
            f"{untouched.get('AggregationConfigurations')!r}"
        )

    accepted = ct.put_event_configuration(TrailName=trail_arn, AggregationConfigurations=_AGGREGATION)
    assert accepted["TrailARN"] == trail_arn, (
        f"PutEventConfiguration by the real ARN answered TrailARN {accepted['TrailARN']!r}"
    )
    stored = ct.get_event_configuration(TrailName=trail)
    assert stored.get("AggregationConfigurations") == _AGGREGATION, (
        f"the trail read back aggregation {stored.get('AggregationConfigurations')!r}, "
        f"expected {_AGGREGATION!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
