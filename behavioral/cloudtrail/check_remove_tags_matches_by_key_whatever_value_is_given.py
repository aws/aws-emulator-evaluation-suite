"""remove-tags-matches-by-key-whatever-value-is-given."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "remove-tags-matches-by-key-whatever-value-is-given"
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


def _drain_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"could not empty the trail bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _trail_bucket(ctx, s3) -> str:
    """An own bucket with the policy CloudTrail requires before it accepts a trail on it."""
    bucket = ctx.unique_name("sim2real-ct-untag-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    svc = {"Service": "cloudtrail.amazonaws.com"}
    statements = [
        {"Effect": "Allow", "Principal": svc, "Action": "s3:GetBucketAcl",
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Principal": svc, "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    return bucket


def _trail(ctx, ct, bucket: str) -> str:
    """Create a trail, retrying only while CloudTrail does not yet see the fresh bucket policy."""
    name = ctx.unique_name("sim2real-ct-untag-")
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


def _listed(ct, arn: str) -> dict:
    """The trail's tags as ListTags reports them, keyed by tag key."""
    resources = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    assert len(resources) == 1 and resources[0]["ResourceId"] == arn, (
        f"ListTags answered for {len(resources)} resource(s), not just the trail"
    )
    return {t["Key"]: t.get("Value") for t in resources[0].get("TagsList", [])}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RemoveTags drops a trail tag by its key alone: a Value that differs from the stored one still
    removes it, a key the trail never had is accepted as a no-op, and other tags are untouched.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_RemoveTags.html
    """
    ct = ctx.client("cloudtrail")
    arn = _trail(ctx, ct, _trail_bucket(ctx, ctx.client("s3")))

    ct.add_tags(ResourceId=arn, TagsList=[
        {"Key": "team", "Value": "storage"},
        {"Key": "tier", "Value": "gold"},
        {"Key": "region-role", "Value": "primary"},
    ])
    start = _listed(ct, arn)
    assert start == {"team": "storage", "tier": "gold", "region-role": "primary"}, start

    # The Value named here is not the one stored under 'team'; the tag is removed anyway.
    resp = ct.remove_tags(ResourceId=arn, TagsList=[{"Key": "team", "Value": "compute"}])
    assert {k for k in resp if k != "ResponseMetadata"} == set(), f"RemoveTags returned {resp!r}"
    after_mismatch = _listed(ct, arn)
    assert after_mismatch == {"tier": "gold", "region-role": "primary"}, (
        f"RemoveTags with a non-matching Value left the trail with {after_mismatch!r}"
    )

    # A key the trail does not carry is accepted and removes nothing else.
    ct.remove_tags(ResourceId=arn, TagsList=[{"Key": "never-present"}])
    after_absent = _listed(ct, arn)
    assert after_absent == {"tier": "gold", "region-role": "primary"}, (
        f"removing an absent key changed the tags to {after_absent!r}"
    )

    # Key-only removal beside an absent key: the present one goes, the request is not refused.
    ct.remove_tags(ResourceId=arn, TagsList=[{"Key": "tier"}, {"Key": "also-never-present"}])
    final = _listed(ct, arn)
    assert final == {"region-role": "primary"}, f"after removing 'tier' the trail lists {final!r}"

    # The removed key is free again: adding it back stores the new value.
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "team", "Value": "platform"}])
    restored = _listed(ct, arn)
    assert restored == {"region-role": "primary", "team": "platform"}, (
        f"re-adding a removed key left the trail with {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
