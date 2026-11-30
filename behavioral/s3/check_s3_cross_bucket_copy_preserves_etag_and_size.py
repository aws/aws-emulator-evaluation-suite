"""s3-cross-bucket-copy-preserves-etag-and-size."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-cross-bucket-copy-preserves-etag-and-size"
GROUP = "bucket-compare"
SERVICES = ["s3"]

# The bytes and prefixes the two seeded folders hold: the
# assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject into a second, versioned bucket preserves the source's ETag and byte size under a
    new key, and mints its own version id distinct from the source's.
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-cpy1-")
    b2 = _make_bucket(ctx, "sim2real-scn-cpy2-")
    src = s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY)

    res = s3.copy_object(
        Bucket=b2, Key=_DIR2 + _LEAF, CopySource={"Bucket": b1, "Key": _DIR1 + _LEAF}
    )
    assert res["CopyObjectResult"]["ETag"] == src["ETag"] == _md5_etag(_BODY), (
        f"the copy's ETag must equal the source's {src['ETag']!r}; CopyObjectResult reports "
        f"{res['CopyObjectResult']['ETag']!r}"
    )
    assert res.get("VersionId") and res["VersionId"] != "null", (
        f"the destination is versioned, so the copy must carry a real version id; got "
        f"{res.get('VersionId')!r}"
    )
    assert res.get("VersionId") != src.get("VersionId"), (
        f"the copy is a new object version in another bucket, yet it reuses the source's id "
        f"{src.get('VersionId')!r}"
    )

    dst = _list_all(s3, b2)
    assert [(o["Key"], o["Size"], o["ETag"]) for o in dst] == [
        (_DIR2 + _LEAF, len(_BODY), src["ETag"])
    ], f"the destination must list exactly the copied object; got {dst!r}"
    got = s3.get_object(Bucket=b2, Key=_DIR2 + _LEAF)["Body"].read()
    assert got == _BODY, f"the copied object's bytes are {got!r}, expected {_BODY!r}"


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-behav", "Value": "true"}]})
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
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
