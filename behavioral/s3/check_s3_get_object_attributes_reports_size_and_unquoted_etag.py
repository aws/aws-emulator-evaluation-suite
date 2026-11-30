"""s3-get-object-attributes-reports-size-and-unquoted-etag."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-get-object-attributes-reports-size-and-unquoted-etag"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The bytes and prefixes the two seeded folders hold: the
# assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObjectAttributes reports the same size and ETag a listing does — with the ETag UNQUOTED.

    ObjectSize equals ListObjectsV2's Size, StorageClass defaults to STANDARD, and the ETag is the
    same MD5 but WITHOUT the double quotes ListObjectsV2 and HeadObject carry.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-goa-")
    put = s3.put_object(Bucket=bucket, Key=_DIR1 + _LEAF, Body=_BODY)

    listed = _list_all(s3, bucket)
    assert len(listed) == 1, f"one object was written; the listing returned {listed!r}"
    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=_DIR1 + _LEAF, ObjectAttributes=["ETag", "ObjectSize", "StorageClass"]
    )
    assert attrs.get("ObjectSize") == listed[0]["Size"] == 14, (
        f"ObjectSize {attrs.get('ObjectSize')!r} must equal the listed Size {listed[0]['Size']!r}"
    )
    assert attrs.get("ETag") == hashlib.md5(_BODY).hexdigest(), (
        f"GetObjectAttributes returns the ETag WITHOUT quotes, "
        f"{hashlib.md5(_BODY).hexdigest()!r}; got {attrs.get('ETag')!r}"
    )
    assert listed[0]["ETag"] == '"' + attrs["ETag"] + '"', (
        f"the listing's quoted ETag {listed[0]['ETag']!r} must be the attributes' ETag in quotes"
    )
    assert attrs.get("StorageClass") == "STANDARD", (
        f"no storage class was requested, so it must default to STANDARD; got "
        f"{attrs.get('StorageClass')!r}"
    )
    assert attrs.get("VersionId") == put.get("VersionId"), (
        f"the attributes must describe the current version {put.get('VersionId')!r}; got "
        f"{attrs.get('VersionId')!r}"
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises.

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
