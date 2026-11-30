"""s3-get-object-if-match-foreign-etag-rejected-precondition-failed."""

from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-get-object-if-match-foreign-etag-rejected-precondition-failed"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

# The assertions depend on the 14-byte length and on the two folder names differing.
_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject's If-Match compares the literal stored ETag value, not the identity of whatever
    object it came from: a value equal to it from an unrelated, different-bucket object succeeds,
    a different-content object's ETag is PreconditionFailed, and If-None-Match on it is 304."""
    s3 = ctx.client("s3")
    b1 = _make_bucket(ctx, "sim2real-scn-ifm1-")
    b2 = _make_bucket(ctx, "sim2real-scn-ifm2-")
    s3.put_object(Bucket=b1, Key=_DIR1 + _LEAF, Body=_BODY)
    same = s3.put_object(Bucket=b2, Key=_DIR2 + _LEAF, Body=_BODY)["ETag"]
    foreign = s3.put_object(Bucket=b2, Key=_DIR2 + "other.txt", Body=b"Goodbye world!")["ETag"]
    assert foreign != same, f"the foreign body must hash differently; both are {same!r}"

    ok = s3.get_object(Bucket=b1, Key=_DIR1 + _LEAF, IfMatch=same)["Body"].read()
    assert ok == _BODY, f"If-Match with the identical object's ETag must return the body; got {ok!r}"

    got = _error(lambda: s3.get_object(Bucket=b1, Key=_DIR1 + _LEAF, IfMatch=foreign))
    assert got == ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold"), (
        f"If-Match {foreign!r} does not match the stored {same!r}; expected PreconditionFailed "
        f"with the pre-condition message; got {got!r}"
    )
    code, _msg = _error(lambda: s3.get_object(Bucket=b1, Key=_DIR1 + _LEAF, IfNoneMatch=same))
    assert code == "304", f"If-None-Match on the equal ETag must answer 304; got {code!r}"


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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


def _error(fn) -> tuple[str, str | None]:
    """The AWS error code and message fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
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
