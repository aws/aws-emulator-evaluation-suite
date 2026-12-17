"""event-selectors-data-resources-over-250-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-selectors-data-resources-over-250-rejected"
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
    bucket = ctx.unique_name("sim2real-behav-ctdr-").lower()
    trail = ctx.unique_name("sim2real-behav-ctdr-trail-")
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


def _selectors(bucket: str, sizes: list[int]) -> list[dict]:
    """Basic selectors on object prefixes of the check's bucket, ``sizes[i]`` values in selector i."""
    out, n = [], 0
    for size in sizes:
        values = [f"arn:aws:s3:::{bucket}/prefix-{n + i:03d}/" for i in range(size)]
        n += size
        out.append(
            {
                "ReadWriteType": "WriteOnly",
                "IncludeManagementEvents": False,
                "DataResources": [{"Type": "AWS::S3::Object", "Values": values}],
            }
        )
    return out


def _stored_values(ct, trail: str) -> list[list[str]]:
    got = ct.get_event_selectors(TrailName=trail)["EventSelectors"]
    return [[v for dr in sel["DataResources"] for v in dr["Values"]] for sel in got]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trail holds at most 250 data resources across all its event selectors: 125+125 is stored
    whole, while 126+125 is refused with InvalidEventSelectorsException and leaves the 250 in place.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/WhatIsCloudTrail-Limits.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail, bucket = _trail_on_own_bucket(ctx, ct, s3)

    at_limit = _selectors(bucket, [125, 125])
    ct.put_event_selectors(TrailName=trail, EventSelectors=at_limit)
    want = [sel["DataResources"][0]["Values"] for sel in at_limit]
    stored = _stored_values(ct, trail)
    assert stored == want, (
        f"the 250-value selector set was not stored as sent: "
        f"{[len(v) for v in stored]!r} values per selector, expected [125, 125]"
    )

    over = _selectors(bucket, [126, 125])
    code, message = _refusal(lambda: ct.put_event_selectors(TrailName=trail, EventSelectors=over))
    assert (code, message) == (
        "InvalidEventSelectorsException",
        "Specify a valid number of DataResources.Values (0 to 250) for all your selectors",
    ), f"251 data resources across two selectors answered {code!r}: {message!r}"

    after = _stored_values(ct, trail)
    assert after == want, (
        f"the refused write changed the stored selectors: {[len(v) for v in after]!r} values "
        f"per selector, expected the earlier [125, 125]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
