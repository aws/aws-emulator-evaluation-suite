"""s3-head-object-sibling-bucket-folder-key-rejected-not-found."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-head-object-sibling-bucket-folder-key-rejected-not-found"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

# The bytes and prefixes the scenario's stack's two BucketDeployments seed, copied verbatim: the
# assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """HeadObject for the first bucket's folder key in the second bucket fails with the bare code
    "404" (a bodiless HEAD cannot carry NoSuchKey); the second bucket's own key resolves.
    """
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-nf1-")
    b2 = _make_bucket(ctx, "sim2real-scn-nf2-")
    s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY)
    s3.put_object(Bucket=b2, Key=_DIR2 + _LEAF, Body=_BODY)

    control = s3.head_object(Bucket=b2, Key=_DIR2 + _LEAF)
    assert control["ContentLength"] == 14, f"the control key must resolve; got {control!r}"

    code, message = _rejection(lambda: s3.head_object(Bucket=b2, Key=_DIR1 + _LEAF))
    assert code == "404", (
        f"{_DIR1 + _LEAF!r} lives only in the first bucket; HeadObject on the second must fail "
        f"with the bare 404 code, got {code!r}"
    )
    assert message == "Not Found", (
        f"a bodiless HeadObject 404 carries only the HTTP reason phrase; got {message!r}"
    )
    code, message = _rejection(lambda: s3.get_object(Bucket=b2, Key=_DIR1 + _LEAF))
    assert code == "NoSuchKey", f"GetObject's error body names NoSuchKey; got {code!r}"
    assert message == "The specified key does not exist.", (
        f"NoSuchKey must carry S3's own message; got {message!r}"
    )
    assert [o["Key"] for o in _list_all(s3, b2)] == [_DIR2 + _LEAF], (
        "the failed reads must not have created anything in the second bucket"
    )


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name; optionally versioned, SSE-S3, access-blocked, TLS-only.

    Cleanup is registered before the hardening calls so a failure in any of them cannot strand it.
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Deleting keys alone leaves noncurrent versions behind and delete_bucket fails BucketNotEmpty.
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
