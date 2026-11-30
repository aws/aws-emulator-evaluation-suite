"""s3-list-objects-v2-malformed-continuation-token-rejected."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-list-objects-v2-malformed-continuation-token-rejected"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

# The bytes and prefixes the two seeded folders hold: the
# assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A continuation token is a plain sort cursor, not bound to the bucket that minted it: a forged
    token is rejected InvalidArgument, but a genuine token still resumes correctly when replayed
    against a different bucket, listing whatever sorts after the cursor there.
    """
    s3 = ctx.client("s3")
    bucket1 = _make_bucket(ctx, "sim2real-scn-tok1-")
    bucket2 = _make_bucket(ctx, "sim2real-scn-tok2-")
    for key in (_DIR1 + _LEAF, _DIR2 + _LEAF):
        s3.put_object(Bucket=bucket1, Key=key, Body=_BODY)
    s3.put_object(Bucket=bucket2, Key=_DIR2 + _LEAF, Body=_BODY)

    first = s3.list_objects_v2(Bucket=bucket1, MaxKeys=1)
    assert first.get("IsTruncated") is True and first.get("NextContinuationToken"), (
        f"MaxKeys=1 over two keys must truncate with a token; got {first!r}"
    )
    token = first["NextContinuationToken"]
    rest = s3.list_objects_v2(Bucket=bucket1, MaxKeys=1, ContinuationToken=token)
    assert [o["Key"] for o in rest.get("Contents") or []] == [_DIR2 + _LEAF], (
        f"the real token must resume at the second key; got {rest.get('Contents')!r}"
    )

    code, message = _error(lambda: s3.list_objects_v2(Bucket=bucket1, ContinuationToken=_DIR2))
    assert (code, message) == ("InvalidArgument", "The continuation token provided is incorrect"), (
        f"a forged continuation token must be rejected InvalidArgument/'The continuation token "
        f"provided is incorrect'; got {(code, message)!r}"
    )

    cross = s3.list_objects_v2(Bucket=bucket2, ContinuationToken=token)
    assert [o["Key"] for o in cross.get("Contents") or []] == [_DIR2 + _LEAF], (
        f"a continuation token is a plain sort cursor, not bound to the bucket that minted it: "
        f"bucket1's token (resume after {_DIR1 + _LEAF!r}) replayed against bucket2 must still "
        f"list the key there that sorts after it; got {cross.get('Contents')!r}"
    )
    assert cross.get("IsTruncated") is False, (
        f"bucket2 holds nothing past the cursor, so the cross-bucket page must not be truncated; "
        f"got {cross.get('IsTruncated')!r}"
    )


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


def _list_all(s3, bucket: str, **kwargs) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, **kwargs):
        out.extend(page.get("Contents") or [])
    return out


def _md5_etag(body: bytes) -> str:
    """The quoted ETag S3 gives a single-part, SSE-S3 (or unencrypted) object: its hex MD5."""
    return '"' + hashlib.md5(body).hexdigest() + '"'


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The estate's buckets are versioned, so a plain delete_object leaves noncurrent versions behind
    and delete_bucket fails BucketNotEmpty.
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
