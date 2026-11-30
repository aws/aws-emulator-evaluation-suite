"""s3-two-bucket-compare-derives-differing-prefixes-identical-content."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-two-bucket-compare-derives-differing-prefixes-identical-content"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Two buckets compared by listing: the top-level folders differ, the size and content do not.

    Equal bytes in two buckets list equal Size and equal ETags (each the object's MD5).
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-cmp1-")
    b2 = _make_bucket(ctx, "sim2real-scn-cmp2-")
    s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY)
    s3.put_object(Bucket=b2, Key=_DIR2 + _LEAF, Body=_BODY)

    derived = {}
    for bucket in (b1, b2):
        contents = _list_all(s3, bucket)
        # Cardinality FIRST: an empty listing would make every comparison below vacuous.
        assert len(contents) == 1, (
            f"{bucket} was seeded with exactly one object; ListObjectsV2 returned "
            f"{[c.get('Key') for c in contents]!r}"
        )
        obj = contents[0]
        key = obj["Key"]
        derived[bucket] = (key.rsplit("/", 1)[0] + "/", obj["Size"], obj["ETag"])

    dir1, size1, etag1 = derived[b1]
    dir2, size2, etag2 = derived[b2]
    assert (dir1, dir2) == (_DIR1, _DIR2), (
        f"the folder derived from each listing must be the prefix written under; got "
        f"{dir1!r} and {dir2!r}, expected {_DIR1!r} and {_DIR2!r}"
    )
    assert dir1 != dir2, f"the two buckets must report DIFFERENT structures, both read {dir1!r}"
    assert size1 == size2 == len(_BODY) == 14, (
        f"both objects hold the same {len(_BODY)} bytes; listings report sizes {size1!r} and {size2!r}"
    )
    assert etag1 == etag2, (
        f"identical bytes in two buckets must list identical ETags; got {etag1!r} and {etag2!r}"
    )
    assert etag1 == _md5_etag(_BODY), (
        f"a single-part SSE-S3 object's ETag is its quoted hex MD5 {_md5_etag(_BODY)!r}; the listing "
        f"reports {etag1!r}"
    )
    # Content, not just metadata: the bytes read back are the bytes written, in both buckets.
    for bucket, key in ((b1, _DIR1 + _LEAF), (b2, _DIR2 + _LEAF)):
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == _BODY, f"GetObject {bucket}/{key} returned {got!r}, expected {_BODY!r}"


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A uniquely-named bucket, optionally versioned, SSE-S3 and fully public-access-blocked.

    Cleanup is registered BEFORE the hardening calls so a failure in any of them cannot strand it.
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

    A versioned bucket keeps noncurrent versions after delete_object, so delete_bucket fails.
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
