"""s3-same-size-different-bytes-lists-distinct-etags."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-same-size-different-bytes-lists-distinct-etags"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Two equal-length objects whose bytes differ list equal Sizes but distinct, content-derived ETags.

    Each ETag must be the MD5 of its OWN body, not a function of length, key or bucket: an emulator
    that derives ETags from size, or returns a constant, passes the identical-content case and fails here.
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-diff1-")
    b2 = _make_bucket(ctx, "sim2real-scn-diff2-")
    other = _BODY[:-1] + b"?"
    assert len(other) == len(_BODY), "the variant body must keep the same length"
    s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY)
    s3.put_object(Bucket=b2, Key=_DIR2 + _LEAF, Body=other)

    l1, l2 = _list_all(s3, b1), _list_all(s3, b2)
    assert len(l1) == 1 and len(l2) == 1, (
        f"each bucket holds one object; listings returned {l1!r} and {l2!r}"
    )
    assert l1[0]["Size"] == l2[0]["Size"] == 14, (
        f"both bodies are 14 bytes; listings report {l1[0]['Size']!r} and {l2[0]['Size']!r}"
    )
    assert l1[0]["ETag"] != l2[0]["ETag"], (
        f"different bytes of equal length must list DIFFERENT ETags; both read {l1[0]['ETag']!r}"
    )
    assert (l1[0]["ETag"], l2[0]["ETag"]) == (_md5_etag(_BODY), _md5_etag(other)), (
        f"each ETag must be its own body's MD5: expected {(_md5_etag(_BODY), _md5_etag(other))!r}, "
        f"got {(l1[0]['ETag'], l2[0]['ETag'])!r}"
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "audit"}]})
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    A versioned bucket keeps noncurrent versions after delete_object, so delete_bucket fails
    BucketNotEmpty unless every version and delete marker is purged first.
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
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
