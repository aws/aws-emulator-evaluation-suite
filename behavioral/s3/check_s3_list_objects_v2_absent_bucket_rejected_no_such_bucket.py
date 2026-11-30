"""s3-list-objects-v2-absent-bucket-rejected-no-such-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-list-objects-v2-absent-bucket-rejected-no-such-bucket"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

_NO_SUCH_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_DIR1 = "mydocuments/"
_LEAF = "sample.txt"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A never-created bucket rejects ListObjectsV2 NoSuchBucket, not an empty listing.

    A real but EMPTY bucket lists zero keys successfully (the control); an absent one raises
    NoSuchBucket on ListObjectsV2 and the bare 404 on HeadObject.
    """
    s3 = ctx.client("s3")
    empty = _make_bucket(ctx, "sim2real-scn-empty-")
    resp = s3.list_objects_v2(Bucket=empty)
    assert resp.get("KeyCount") == 0 and "Contents" not in resp, (
        f"an existing empty bucket lists zero keys and no Contents; got {resp!r}"
    )

    absent = ctx.unique_name("sim2real-scn-absent-")
    err = _error(lambda: s3.list_objects_v2(Bucket=absent))
    assert err == _NO_SUCH_BUCKET, (
        f"listing the never-created bucket {absent!r} must fail NoSuchBucket with "
        f"{_NO_SUCH_BUCKET[1]!r}; got {err!r}"
    )
    code = _error_code(lambda: s3.head_object(Bucket=absent, Key=_DIR1 + _LEAF))
    assert code == "404", f"HeadObject in an absent bucket must fail with the bare 404; got {code!r}"


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name, cleanup registered at once; optionally hardened like the estate.

    The estate's buckets are versioned, SSE-S3 by default, fully public-access-blocked and carry an
    enforce-TLS deny policy. Cleanup is registered BEFORE the hardening calls so a failure in any of
    them cannot strand the bucket.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if hardened:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
    return bucket


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The estate's buckets are versioned, so a plain delete_object leaves noncurrent versions behind
    and delete_bucket fails BucketNotEmpty — which ctx.on_cleanup swallows, leaking silently.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
