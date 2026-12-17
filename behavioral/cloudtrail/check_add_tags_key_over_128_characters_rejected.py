"""add-tags-key-over-128-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-key-over-128-characters-rejected"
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
    bucket = ctx.unique_name("sim2real-behav-ctkl-").lower()
    trail = ctx.unique_name("sim2real-behav-ctkl-trail-")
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


def _tags_of(ct, arn: str) -> dict:
    entries = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    assert [e["ResourceId"] for e in entries] == [arn], f"ListTags answered for {entries!r}"
    return {t["Key"]: t.get("Value") for t in entries[0]["TagsList"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trail tag key of exactly 128 characters is stored, while one of 129 is refused with
    InvalidTagParameterException and leaves the trail's tags as they were.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_Tag.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail, _bucket = _trail_on_own_bucket(ctx, ct, s3)
    arn = ct.get_trail(Name=trail)["Trail"]["TrailARN"]

    key_128 = "edge-" + "k" * 123
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": key_128, "Value": "at-limit"}])
    want = {"sim2real": CHECK, key_128: "at-limit"}
    stored = _tags_of(ct, arn)
    assert stored == want, f"after a 128-character key the trail holds {stored!r}"

    key_129 = key_128 + "x"
    code, message = _refusal(
        lambda: ct.add_tags(ResourceId=arn, TagsList=[{"Key": key_129, "Value": "over-limit"}])
    )
    assert (code, message) == (
        "InvalidTagParameterException",
        "Tag key length cannot be more than 128 characters.",
    ), f"a 129-character key answered {code!r}: {message!r}"

    after = _tags_of(ct, arn)
    assert after == want, f"the refused AddTags changed the tags to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
