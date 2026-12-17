"""tag-requests-repeating-a-key-or-empty-rejected-atomically."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "tag-requests-repeating-a-key-or-empty-rejected-atomically"
GROUP = "tags"
SERVICES = ["cloudtrail"]

_REPEATED = "Multiple tags cannot have the same key."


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


def _refused(fn) -> tuple:
    """(code, message) ``fn`` is refused with; success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the tag request was accepted and returned {result!r}")


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            stuck = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if stuck:
                raise AssertionError(f"objects could not be deleted: {stuck[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _destination(ctx, s3) -> str:
    """A bucket of the check's own that CloudTrail accepts as a trail destination."""
    bucket = ctx.unique_name("sim2real-ct-duptag-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    who = {"Service": "cloudtrail.amazonaws.com"}
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": who, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Principal": who, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(doc))
    return bucket


def _make_trail(ctx, ct, bucket: str) -> str:
    """A trail of the check's own; only a not-yet-visible bucket policy is waited out."""
    name = ctx.unique_name("sim2real-ct-duptag-")
    for attempt in range(6):
        try:
            arn = ct.create_trail(Name=name, S3BucketName=bucket)["TrailARN"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))
    return arn


def _current(ct, arn: str) -> dict:
    """ListTags for the one trail, keyed by tag key."""
    found = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    assert [r["ResourceId"] for r in found] == [arn], f"ListTags answered for {len(found)} resource(s)"
    return {t["Key"]: t.get("Value") for t in found[0].get("TagsList", [])}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddTags and RemoveTags refuse a request naming one key twice (AddTags even with equal
    values), and AddTags refuses an empty list; a refused request applies none of its entries.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AddTags.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_RemoveTags.html
    """
    ct = ctx.client("cloudtrail")
    arn = _make_trail(ctx, ct, _destination(ctx, ctx.client("s3")))
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "keep", "Value": "1"}, {"Key": "drop", "Value": "2"}])
    baseline = {"keep": "1", "drop": "2"}
    assert _current(ct, arn) == baseline, _current(ct, arn)

    # A valid new key travels beside the repeated one; the refusal must not apply it.
    got = _refused(lambda: ct.add_tags(ResourceId=arn, TagsList=[
        {"Key": "fresh", "Value": "x"}, {"Key": "twice", "Value": "a"}, {"Key": "twice", "Value": "b"},
    ]))
    assert got == ("InvalidTagParameterException", _REPEATED), f"AddTags with a repeated key: {got!r}"
    assert _current(ct, arn) == baseline, f"a refused AddTags changed the tags to {_current(ct, arn)!r}"

    # Equal values do not make the repetition acceptable.
    got = _refused(lambda: ct.add_tags(ResourceId=arn, TagsList=[
        {"Key": "twice", "Value": "a"}, {"Key": "twice", "Value": "a"},
    ]))
    assert got == ("InvalidTagParameterException", _REPEATED), f"AddTags with an equal pair twice: {got!r}"
    assert _current(ct, arn) == baseline, _current(ct, arn)

    got = _refused(lambda: ct.add_tags(ResourceId=arn, TagsList=[]))
    assert got == ("InvalidTagParameterException", "Please provide at least one tag."), (
        f"AddTags with no tags: {got!r}"
    )
    assert _current(ct, arn) == baseline, _current(ct, arn)

    # RemoveTags applies the same rule: the repeated 'drop' and the listed 'keep' both stay.
    got = _refused(lambda: ct.remove_tags(ResourceId=arn, TagsList=[
        {"Key": "keep"}, {"Key": "drop"}, {"Key": "drop"},
    ]))
    assert got == ("InvalidTagParameterException", _REPEATED), f"RemoveTags with a repeated key: {got!r}"
    assert _current(ct, arn) == baseline, f"a refused RemoveTags changed the tags to {_current(ct, arn)!r}"

    # Legal neighbours: each key once is accepted and takes effect.
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "fresh", "Value": "x"}, {"Key": "twice", "Value": "b"}])
    grown = _current(ct, arn)
    assert grown == {"keep": "1", "drop": "2", "fresh": "x", "twice": "b"}, f"after a valid AddTags: {grown!r}"
    ct.remove_tags(ResourceId=arn, TagsList=[{"Key": "drop"}, {"Key": "twice"}])
    shrunk = _current(ct, arn)
    assert shrunk == {"keep": "1", "fresh": "x"}, f"after a valid RemoveTags: {shrunk!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
