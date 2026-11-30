"""s3-sha256-checksum-compares-content-across-buckets."""

from __future__ import annotations

import base64
import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-sha256-checksum-compares-content-across-buckets"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# Fixed bytes and distinct folder names: the assertions below depend on the 14-byte length and on
# the two prefixes differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A SHA-256 checksum requested at upload is the same in two buckets with different encryption.

    HeadObject(ChecksumMode=ENABLED) returns it identically under SSE-S3 and SSE-KMS: the digest
    is a property of the bytes, not of how each bucket encrypts them at rest.
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-sha1-", sse="AES256")
    b2 = _make_bucket(ctx, "sim2real-scn-sha2-", sse="aws:kms")
    want = base64.b64encode(hashlib.sha256(_BODY).digest()).decode()

    heads = []
    for bucket, key in ((b1, _DIR1 + _LEAF), (b2, _DIR2 + _LEAF)):
        put = s3.put_object(Bucket=bucket, Key=key, Body=_BODY, ChecksumAlgorithm="SHA256")
        assert put.get("ChecksumSHA256") == want, (
            f"PutObject must echo the SHA-256 {want!r}; got {put.get('ChecksumSHA256')!r}"
        )
        head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        assert head["ContentLength"] == 14, f"{bucket}/{key} is {head['ContentLength']!r} bytes"
        heads.append(head)

    sse = [h.get("ServerSideEncryption") for h in heads]
    assert sse == ["AES256", "aws:kms"], (
        f"the two buckets must store the object under DIFFERENT encryption, or the checksum match "
        f"below proves nothing; got {sse!r}"
    )
    got = [h.get("ChecksumSHA256") for h in heads]
    assert got == [want, want], (
        f"HeadObject(ChecksumMode=ENABLED) must return the stored SHA-256 {want!r} in both buckets "
        f"despite the different encryption; got {got!r}"
    )


def _make_bucket(ctx, prefix: str, *, sse: str) -> str:
    """A versioned, public-access-blocked bucket under ctx.unique_name, defaulting to `sse`."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "simparity-check", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": sse}}]},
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

    The bucket is versioned, so a plain delete_object leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty.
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
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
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
