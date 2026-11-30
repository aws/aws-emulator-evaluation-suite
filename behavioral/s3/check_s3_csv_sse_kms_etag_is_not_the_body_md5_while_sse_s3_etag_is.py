"""s3-csv-sse-kms-etag-is-not-the-body-md5-while-sse-s3-etag-is."""

from __future__ import annotations

import hashlib

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-sse-kms-etag-is-not-the-body-md5-while-sse-s3-etag-is"
GROUP = "csv-object-etag"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The same CSV gets its MD5 as ETag under SSE-S3, but under SSE-KMS neither of two PUTs of
    identical bytes yields the MD5 as its ETag.
    """
    s3 = ctx.client("s3")
    md5 = hashlib.md5(_CSV).hexdigest()  # noqa: S324 - the ETag algorithm under test, not security
    plain = _estate_bucket(ctx, s3, "sim2real-csv-et3-", kms=False, versioned=False)
    _seed(s3, plain)
    e_plain = s3.head_object(Bucket=plain, Key=_KEY)
    assert e_plain.get("ServerSideEncryption") == "AES256", (
        f"the control bucket must default to SSE-S3; got {e_plain.get('ServerSideEncryption')!r}"
    )
    assert e_plain["ETag"].strip('"') == md5, (
        f"under SSE-S3 a single-part ETag is the body MD5 {md5}; got {e_plain['ETag']!r}"
    )
    kms = _estate_bucket(ctx, s3, "sim2real-csv-etk-", versioned=False)
    first = _seed(s3, kms, key="a.csv")["ETag"].strip('"')
    second = _seed(s3, kms, key="b.csv")["ETag"].strip('"')
    assert md5 not in (first, second), (
        f"under SSE-KMS the ETag must not be the body MD5 {md5}; got {first!r}, {second!r}"
    )


#: No trailing newline: 58 bytes, a header and three rows.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """Create a bucket (versioned, SSE-KMS default with the AWS managed key) and register teardown."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if kms:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
        )
    return bucket


def _seed(s3, bucket: str, key: str = None, body: bytes = None, **kwargs) -> dict:
    """PutObject the seeded CSV with Content-Type text/csv."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket;
    raise unless already gone."""
    s3 = ctx.client("s3")
    try:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchBucket":
                raise
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
