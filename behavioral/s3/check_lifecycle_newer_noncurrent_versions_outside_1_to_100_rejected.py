"""lifecycle-newer-noncurrent-versions-outside-1-to-100-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-newer-noncurrent-versions-outside-1-to-100-rejected"
GROUP = "lifecycle-validation"
SERVICES = ["s3"]

_OUT_OF_RANGE = (
    "InvalidArgument",
    "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be a positive integer and not exceed 100",
)


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _ignore_missing(undo, *gone_codes):
    """Run ``undo``; only the codes that mean the resource is already gone are tolerated."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return _run


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(call):
    """The (code, message) a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the lifecycle configuration was accepted: {answer.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _rule(count):
    return {
        "ID": "keep-newest-noncurrent",
        "Status": "Enabled",
        "Filter": {"Prefix": "archive/"},
        "NoncurrentVersionExpiration": {"NoncurrentDays": 30, "NewerNoncurrentVersions": count},
    }


def _stored_counts(s3, bucket):
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    return [r["NoncurrentVersionExpiration"].get("NewerNoncurrentVersions") for r in rules]


def _converged(ctx, s3, bucket, want):
    """Poll the stored rule until it reads ``want``; a lifecycle write may surface late."""
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        try:
            seen = _stored_counts(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            seen = None
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A noncurrent-expiration rule may retain 1 to 100 newer noncurrent versions: 100 is stored,
    while 101 and 0 are refused and leave the stored rule as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_NoncurrentVersionExpiration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcnnv-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_ignore_missing(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule(100)]})
    stored = _converged(ctx, s3, bucket, [100])
    assert stored == [100], f"the rule retaining 100 versions read back as {stored!r}"

    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule(101)]}))
    assert got == _OUT_OF_RANGE, f"NewerNoncurrentVersions=101 was refused with {got!r}"
    stored = _stored_counts(s3, bucket)
    assert stored == [100], f"after the refused 101 the stored rule reads {stored!r}, expected [100]"

    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule(0)]}))
    assert got == _OUT_OF_RANGE, f"NewerNoncurrentVersions=0 was refused with {got!r}"
    stored = _stored_counts(s3, bucket)
    assert stored == [100], f"after the refused 0 the stored rule reads {stored!r}, expected [100]"

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule(1)]})
    stored = _converged(ctx, s3, bucket, [1])
    assert stored == [1], f"the rule retaining 1 version read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
