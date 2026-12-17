"""create-trail-with-invalid-tags-rejected-and-creates-nothing."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-trail-with-invalid-tags-rejected-and-creates-nothing"
GROUP = "tags"
SERVICES = ["cloudtrail"]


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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateTrail accepted tags AWS refuses and returned {result!r}")


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            left = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
            if left:
                raise AssertionError(f"bucket objects survived deletion: {left[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _policied_bucket(ctx, s3) -> str:
    """An own bucket that CloudTrail may deliver to, so only the tags can be at fault."""
    bucket = ctx.unique_name("sim2real-ct-badtag-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    trail_svc = {"Service": "cloudtrail.amazonaws.com"}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": trail_svc, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Principal": trail_svc, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    return bucket


def _trail_names(ct) -> set:
    """Every trail name ListTrails reports in this Region, across all pages."""
    names = set()
    for page in ct.get_paginator("list_trails").paginate():
        names.update(t["Name"] for t in page.get("Trails", []))
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTrail refuses a 129-character tag key and a key given twice, each with its exact
    message, and creates no trail; the same name with a 128-character key is created with its tags.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_CreateTrail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_Tag.html
    """
    ct = ctx.client("cloudtrail")
    bucket = _policied_bucket(ctx, ctx.client("s3"))
    name = ctx.unique_name("sim2real-ct-badtag-")
    # Registered before any create: a target that wrongly accepts a refused create is cleaned up.
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=name), "TrailNotFoundException"))

    def assert_no_trail(after: str) -> None:
        described = ct.describe_trails(trailNameList=[name])["trailList"]
        assert described == [], f"after {after}, DescribeTrails lists {len(described)} trail(s)"
        assert name not in _trail_names(ct), f"after {after}, ListTrails includes the trail name"

    # The bucket policy can take a moment to be visible to CloudTrail; wait on the refusal that
    # names it, so the tag refusal below is the only thing at fault.
    too_long = [{"Key": "purpose", "Value": "audit"}, {"Key": "k" * 129, "Value": "v"}]
    for attempt in range(6):
        code, message = _refusal(lambda: ct.create_trail(Name=name, S3BucketName=bucket, TagsList=too_long))
        if code != "InsufficientS3BucketPolicyException" or attempt == 5:
            break
        time.sleep(2 ** attempt)
    assert (code, message) == (
        "InvalidTagParameterException", "Tag key length cannot be more than 128 characters."
    ), f"a 129-character tag key was refused with {(code, message)!r}"
    assert_no_trail("a refused 129-character key")

    repeated = [{"Key": "owner", "Value": "a"}, {"Key": "owner", "Value": "b"}]
    code, message = _refusal(lambda: ct.create_trail(Name=name, S3BucketName=bucket, TagsList=repeated))
    assert (code, message) == (
        "InvalidTagParameterException", "Multiple tags cannot have the same key."
    ), f"a repeated tag key was refused with {(code, message)!r}"
    assert_no_trail("a refused repeated key")

    # Legal neighbour: the key at its 128-character limit, every key distinct.
    at_limit = "k" * 128
    created = ct.create_trail(
        Name=name, S3BucketName=bucket,
        TagsList=[{"Key": "purpose", "Value": "audit"}, {"Key": at_limit, "Value": "v"}],
    )
    assert created["Name"] == name, f"CreateTrail answered for {created.get('Name')!r}"
    arn = created["TrailARN"]
    listed = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    assert [r["ResourceId"] for r in listed] == [arn], f"ListTags answered for {len(listed)} resource(s)"
    stored = {t["Key"]: t.get("Value") for t in listed[0].get("TagsList", [])}
    assert stored == {"purpose": "audit", at_limit: "v"}, (
        f"tags given at creation read back as {sorted((len(k), v) for k, v in stored.items())!r}"
    )
    # The reads that found no trail after each refusal must find this one: read until both
    # DescribeTrails and ListTrails report it, a bounded number of times.
    for _ in range(15):
        described = ct.describe_trails(trailNameList=[name])["trailList"]
        if [(t.get("Name"), t.get("TrailARN")) for t in described] == [(name, arn)] and name in _trail_names(ct):
            break
        time.sleep(2)
    else:
        raise AssertionError(
            f"the created trail is not reported once by DescribeTrails ({len(described)} entries) and by ListTrails"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
