"""s3-old-buckets-head-bucket-with-a-foreign-expected-owner-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-old-buckets-head-bucket-with-a-foreign-expected-owner-rejected"
GROUP = "head-bucket-rejected"
SERVICES = ["s3"]

#: A documentation account id that owns no bucket of this check.
_FOREIGN_ACCOUNT = "111122223333"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """HeadBucket with ExpectedBucketOwner naming another account is a bodiless 403 on a bucket that exists, and 200 with the real owner.

    The bucket-owner condition lets a caller confirm a bucket is its own before counting it.
    """
    s3 = ctx.client("s3")
    name = _make_bucket(ctx, s3, "sim2real-scn-oldb-ebo-")

    # Positive control: the owner's own account id passes the condition.
    head = s3.head_bucket(Bucket=name, ExpectedBucketOwner=ctx.account)
    assert (head["ResponseMetadata"]["HTTPStatusCode"], head.get("BucketRegion")) == (200, ctx.region), (
        f"HeadBucket with the owner's account must answer 200 with BucketRegion {ctx.region!r}; got "
        f"{head['ResponseMetadata']['HTTPStatusCode']!r} / {head.get('BucketRegion')!r}"
    )

    got = _error(lambda: s3.head_bucket(Bucket=name, ExpectedBucketOwner=_FOREIGN_ACCOUNT))
    assert got == ("403", "Forbidden", 403), (
        f"HeadBucket with a foreign ExpectedBucketOwner must be a bodiless 403; got {got!r}"
    )

    # The same call without the condition still succeeds: only the owner check refused it.
    plain = s3.head_bucket(Bucket=name)
    assert plain["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"HeadBucket without ExpectedBucketOwner must answer 200; got "
        f"{plain['ResponseMetadata']['HTTPStatusCode']!r}"
    )


def _error(fn) -> tuple:
    """(code, message, HTTP status) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
