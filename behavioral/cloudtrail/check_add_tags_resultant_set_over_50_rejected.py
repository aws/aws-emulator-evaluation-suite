"""add-tags-resultant-set-over-50-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-resultant-set-over-50-rejected"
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
    bucket = ctx.unique_name("sim2real-behav-ctts-").lower()
    trail = ctx.unique_name("sim2real-behav-ctts-trail-")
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
    """The 50-tag limit applies to the trail's resulting tag set across calls: at 50 tags, overwriting
    an existing key is accepted, while one more new key is refused and stores nothing.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AddTags.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    trail, _bucket = _trail_on_own_bucket(ctx, ct, s3)
    arn = ct.get_trail(Name=trail)["Trail"]["TrailARN"]

    # The trail was created with one tag; 49 more bring the set to exactly 50.
    more = [{"Key": f"slot-{i:02d}", "Value": "first"} for i in range(49)]
    ct.add_tags(ResourceId=arn, TagsList=more)
    want = {"sim2real": CHECK, **{t["Key"]: "first" for t in more}}
    assert _tags_of(ct, arn) == want, f"the 50-tag set was not stored: {_tags_of(ct, arn)!r}"

    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "slot-00", "Value": "second"}])
    want["slot-00"] = "second"
    replaced = _tags_of(ct, arn)
    assert replaced == want, f"overwriting a key at 50 tags left {replaced!r}"

    code, message = _refusal(
        lambda: ct.add_tags(ResourceId=arn, TagsList=[{"Key": "slot-49", "Value": "extra"}])
    )
    assert (code, message) == (
        "TagsLimitExceededException",
        "The resultant tag set must not have more than 50 user tags.",
    ), f"a 51st key in a separate call answered {code!r}: {message!r}"

    after = _tags_of(ct, arn)
    assert after == want, f"the refused AddTags changed the tag set: {len(after)} tags"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
