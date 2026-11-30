"""s3-put-object-checksum-mismatch-rejected-bad-digest."""

from __future__ import annotations

import base64
import hashlib
import time

from behavioral_harness import tags

CHECK = "s3-put-object-checksum-mismatch-rejected-bad-digest"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_LEAF = "sample.txt"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject validates ChecksumSHA256 and Content-MD5 independently: either one mismatching the
    received bytes is BadDigest and stores nothing, even when the other declared digest is correct
    for those same bytes. Both correct together is accepted (the positive control).
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-digest-")
    other = b"Goodbye world!"
    right_sha = base64.b64encode(hashlib.sha256(_BODY).digest()).decode()
    right_md5 = base64.b64encode(hashlib.md5(_BODY).digest()).decode()
    wrong_sha = base64.b64encode(hashlib.sha256(other).digest()).decode()
    wrong_md5 = base64.b64encode(hashlib.md5(other).digest()).decode()

    exc = _error(lambda: s3.put_object(
        Bucket=bucket, Key=_DIR1 + "bad-sha.txt", Body=_BODY, ChecksumSHA256=wrong_sha))
    assert (exc["Code"], exc["Message"]) == (
        "BadDigest", "The SHA256 you specified did not match the calculated checksum."
    ), f"a mismatching ChecksumSHA256 alone must be BadDigest with that message; got {exc!r}"

    exc = _error(lambda: s3.put_object(
        Bucket=bucket, Key=_DIR1 + "sha-ok-md5-bad.txt", Body=_BODY,
        ChecksumSHA256=right_sha, ContentMD5=wrong_md5))
    assert exc["Code"] == "BadDigest", (
        f"a correct ChecksumSHA256 must not excuse a mismatching Content-MD5 on the same put; "
        f"got {exc!r}"
    )

    exc = _error(lambda: s3.put_object(
        Bucket=bucket, Key=_DIR1 + "md5-ok-sha-bad.txt", Body=_BODY,
        ChecksumSHA256=wrong_sha, ContentMD5=right_md5))
    assert exc["Code"] == "BadDigest", (
        f"a correct Content-MD5 must not excuse a mismatching ChecksumSHA256 on the same put; "
        f"got {exc!r}"
    )

    assert _list_all(s3, bucket) == [], (
        f"every rejected upload above must store nothing; the bucket lists {_list_all(s3, bucket)!r}"
    )

    ok = s3.put_object(
        Bucket=bucket, Key=_DIR1 + _LEAF, Body=_BODY, ChecksumSHA256=right_sha, ContentMD5=right_md5)
    assert ok.get("ChecksumSHA256") == right_sha, (
        f"both digests correct together must be accepted; got {ok!r}"
    )
    assert [o["Key"] for o in _list_all(s3, bucket)] == [_DIR1 + _LEAF], "the control put must land"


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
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


def _error(fn) -> dict:
    """The AWS Error dict fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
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
