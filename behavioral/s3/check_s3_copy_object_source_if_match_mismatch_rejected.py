"""s3-copy-object-source-if-match-mismatch-rejected."""

from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-copy-object-source-if-match-mismatch-rejected"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

_BODY = b"cross-bucket-copy-source-bytes"
_SRC_KEY = "src/object.txt"
_DST_KEY = "dst/object.txt"
_PRECONDITION = (
    "PreconditionFailed",
    "At least one of the pre-conditions you specified did not hold",
)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A cross-bucket CopyObject guarded by a mismatching CopySourceIfMatch is rejected with the
    exact PreconditionFailed message and mints no version in the versioned destination, while the
    same copy guarded by the source's real ETag succeeds and mints exactly one.
    """
    s3 = ctx.client("s3")
    src_bucket = _make_bucket(ctx, "sim2real-scn-cif1-")
    dst_bucket = _make_bucket(ctx, "sim2real-scn-cif2-")
    etag = s3.put_object(Bucket=src_bucket, Key=_SRC_KEY, Body=_BODY)["ETag"]
    wrong = _md5_etag(b"not the source bytes")
    source = {"Bucket": src_bucket, "Key": _SRC_KEY}

    refusal = _error(lambda: s3.copy_object(
        Bucket=dst_bucket, Key=_DST_KEY, CopySource=source, CopySourceIfMatch=wrong))
    assert refusal == _PRECONDITION, (
        f"CopySourceIfMatch {wrong!r} does not match the source {etag!r}; expected "
        f"{_PRECONDITION!r}, got {refusal!r}"
    )
    assert _all_versions(s3, dst_bucket) == [], (
        f"a rejected copy must mint no version in the versioned destination; found "
        f"{_all_versions(s3, dst_bucket)!r}"
    )

    res = s3.copy_object(Bucket=dst_bucket, Key=_DST_KEY, CopySource=source, CopySourceIfMatch=etag)
    assert res["CopyObjectResult"]["ETag"] == etag, (
        f"the guarded copy with the real ETag must succeed with ETag {etag!r}; got {res!r}"
    )
    versions = _all_versions(s3, dst_bucket)
    assert [v["VersionId"] for v in versions] == [res["VersionId"]], (
        f"the guarded copy must mint exactly one version {res['VersionId']!r} in the "
        f"destination; found {versions!r}"
    )


def _make_bucket(ctx, prefix: str) -> str:
    """A versioned, SSE-S3, public-access-blocked bucket under ctx.unique_name, tagged and with
    cleanup registered before the hardening calls so a failure in any of them cannot strand it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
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


def _all_versions(s3, bucket: str) -> list[dict]:
    """Every ListObjectVersions `Versions` entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend(page.get("Versions") or [])
    return out


def _md5_etag(body: bytes) -> str:
    """The quoted ETag S3 gives a single-part, SSE-S3 (or unencrypted) object: its hex MD5."""
    return '"' + hashlib.md5(body).hexdigest() + '"'


def _error(fn):
    """The (code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        # NoSuchBucket: the check already deleted it as part of what it grades -- nothing leaked.
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
