"""advanced-event-selectors-over-500-values-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "advanced-event-selectors-over-500-values-rejected"
GROUP = "limits"
SERVICES = ["cloudtrail"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it succeeded: {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for _ in range(10):
        listing = s3.list_objects_v2(Bucket=bucket)
        keys = [{"Key": o["Key"]} for o in listing.get("Contents", [])]
        if not keys:
            break
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _trail_on_own_bucket(ctx, ct, s3) -> tuple[str, str]:
    """A trail (logging never started) writing to a bucket whose policy admits only that trail."""
    bucket = ctx.unique_name("sim2real-behav-ctav-").lower()
    trail = ctx.unique_name("sim2real-behav-ctav-trail-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    source = {"StringEquals": {"aws:SourceArn": trail_arn}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": source,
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
    created = ct.create_trail(
        Name=trail, S3BucketName=bucket, TagsList=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, f"CreateTrail returned ARN {created['TrailARN']!r}"
    return trail, bucket


def _object_selector(bucket: str, prefixes: int) -> list[dict]:
    """One data-event selector whose conditions carry ``prefixes`` + 2 values in total."""
    starts = [f"arn:aws:s3:::{bucket}/part-{i:03d}/" for i in range(prefixes)]
    return [
        {
            "Name": "own-bucket-object-writes",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": starts},
            ],
        }
    ]


def _arn_prefixes(ct, trail: str) -> list[str]:
    got = ct.get_event_selectors(TrailName=trail)
    assert "EventSelectors" not in got, f"basic selectors appeared beside advanced: {got!r}"
    fields = {f["Field"]: f for f in got["AdvancedEventSelectors"][0]["FieldSelectors"]}
    return fields["resources.ARN"]["StartsWith"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Advanced event selectors allow at most 500 condition values in total: a selector with 500 is
    stored whole, one with 501 is refused with InvalidEventSelectorsException and changes nothing.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/WhatIsCloudTrail-Limits.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail, bucket = _trail_on_own_bucket(ctx, ct, s3)

    at_limit = _object_selector(bucket, 498)
    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=at_limit)
    want = at_limit[0]["FieldSelectors"][2]["StartsWith"]
    stored = _arn_prefixes(ct, trail)
    assert stored == want, (
        f"the 500-value selector was not stored as sent: {len(stored)} ARN prefixes read back, "
        f"expected {len(want)}"
    )

    over = _object_selector(bucket, 499)
    code, message = _refusal(
        lambda: ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=over)
    )
    assert (code, message) == (
        "InvalidEventSelectorsException",
        "There are too many filters applied. The maximum allowed number of filters is 500.",
    ), (
        f"501 condition values answered {code!r}: {message!r}"
    )

    after = _arn_prefixes(ct, trail)
    assert after == want, (
        f"the refused write changed the stored selector: {len(after)} ARN prefixes, "
        f"expected the earlier {len(want)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
