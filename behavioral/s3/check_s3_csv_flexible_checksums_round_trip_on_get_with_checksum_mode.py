"""s3-csv-flexible-checksums-round-trip-on-get-with-checksum-mode."""

from __future__ import annotations

import base64
import hashlib
import sys
import zlib

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-flexible-checksums-round-trip-on-get-with-checksum-mode"
GROUP = "csv-object-checksum"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CRC32 and SHA256 checksums supplied on PUT come back as FULL_OBJECT on GET with ChecksumMode
    and on GetObjectAttributes, which omits ObjectParts for a single-part object.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-ck-")
    want = {
        "CRC32": ("ChecksumCRC32", _b64(zlib.crc32(_CSV).to_bytes(4, "big"))),
        "SHA256": ("ChecksumSHA256", _b64(hashlib.sha256(_CSV).digest())),
    }
    for alg, (field, value) in want.items():
        key = f"{alg.lower()}.csv"
        _seed(s3, bucket, key=key, ChecksumAlgorithm=alg)
        resp = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        assert resp["Body"].read() == _CSV, f"{key} must read back the seed"
        assert (resp.get(field), resp.get("ChecksumType")) == (value, "FULL_OBJECT"), (
            f"GET with ChecksumMode must return {field}={value} FULL_OBJECT; got "
            f"{resp.get(field)!r}, {resp.get('ChecksumType')!r}"
        )
        attrs = s3.get_object_attributes(Bucket=bucket, Key=key,
                                         ObjectAttributes=["Checksum", "ObjectSize", "ObjectParts"])
        assert attrs.get("Checksum", {}).get(field) == value and attrs.get("ObjectSize") == len(_CSV), (
            f"GetObjectAttributes must report {field} and the size; got {attrs.get('Checksum')!r}, "
            f"{attrs.get('ObjectSize')!r}"
        )
        assert "ObjectParts" not in attrs, (
            f"a single-part object must not report ObjectParts; got {attrs.get('ObjectParts')!r}"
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
    raise on any failure but NoSuchBucket."""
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
