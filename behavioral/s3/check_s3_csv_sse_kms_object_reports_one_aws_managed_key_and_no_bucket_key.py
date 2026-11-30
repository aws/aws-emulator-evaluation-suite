"""s3-csv-sse-kms-object-reports-one-aws-managed-key-and-no-bucket-key."""

from __future__ import annotations

import sys

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-sse-kms-object-reports-one-aws-managed-key-and-no-bucket-key"
GROUP = "csv-estate-config"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object written under a key-less aws:kms default reports one AWS managed key ARN (this
    account and region, key/ not alias/) on put, head and get, and no BucketKeyEnabled.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-kms-")
    put = _seed(s3, bucket)
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    get = s3.get_object(Bucket=bucket, Key=_KEY)
    get["Body"].read()
    keys = {op: (r.get("ServerSideEncryption"), r.get("SSEKMSKeyId"))
            for op, r in (("put", put), ("head", head), ("get", get))}
    assert len(set(keys.values())) == 1, f"put, head and get must agree on the key; got {keys!r}"
    sse, key_arn = keys["head"]
    assert sse == "aws:kms", f"the object must be SSE-KMS; got {sse!r}"
    prefix = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"
    assert key_arn and key_arn.startswith(prefix) and len(key_arn) > len(prefix), (
        f"SSEKMSKeyId must be a key ARN in this account and region; got {key_arn!r}"
    )
    assert "BucketKeyEnabled" not in head and "BucketKeyEnabled" not in get, (
        f"BucketKeyEnabled must be absent when it was never enabled; head {head.get('BucketKeyEnabled')!r}"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
