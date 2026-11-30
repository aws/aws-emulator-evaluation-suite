"""s3-head-object-reflects-bucket-default-encryption-and-version."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-head-object-reflects-bucket-default-encryption-and-version"
GROUP = "multipart-defaults"
SERVICES = ["s3"]

_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_LEAF = "sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A single-part multipart upload with no SSE header still inherits the bucket's default
    SSE-S3 encryption and mints a real version id, exactly like PutObject does — CompleteMultipartUpload
    is a distinct write path, so one envelope cannot stand in for the other.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-head-")
    key = _DIR1 + _LEAF

    created = s3.create_multipart_upload(Bucket=bucket, Key=key)
    upload_id = created["UploadId"]
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_BODY)
    completed = s3.complete_multipart_upload(
        Bucket=bucket,
        Key=key,
        UploadId=upload_id,
        MultipartUpload={"Parts": [{"ETag": part["ETag"], "PartNumber": 1}]},
    )
    assert completed.get("ServerSideEncryption") == "AES256", (
        f"the bucket's default SSE-S3 rule must apply to a multipart upload that asked for none; "
        f"CompleteMultipartUpload reports {completed.get('ServerSideEncryption')!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == 14, f"ContentLength is {head['ContentLength']!r}, expected 14"
    assert head.get("ServerSideEncryption") == "AES256", (
        f"HeadObject must report the inherited AES256; got {head.get('ServerSideEncryption')!r}"
    )
    assert "SSEKMSKeyId" not in head, (
        f"an SSE-S3 object carries no KMS key id; got {head.get('SSEKMSKeyId')!r}"
    )
    assert head.get("VersionId") == completed.get("VersionId") and head.get("VersionId") not in (
        None,
        "null",
    ), (
        f"a versioned bucket mints a real version id for a completed multipart upload; complete "
        f"{completed.get('VersionId')!r}, head {head.get('VersionId')!r}"
    )
    assert head.get("ContentType") == "binary/octet-stream", (
        f"no content type was sent, so even a completed multipart upload defaults to "
        f"binary/octet-stream; got {head.get('ContentType')!r}"
    )
    assert head.get("Metadata") == {}, f"no user metadata was sent; got {head.get('Metadata')!r}"


def _make_bucket(ctx, prefix: str, *, hardened: bool = True) -> str:
    """A bucket under ctx.unique_name, cleanup registered at once; optionally hardened like the estate.

    The estate's buckets are versioned, SSE-S3 by default and fully public-access-blocked. Cleanup
    is registered BEFORE the hardening calls so a failure in any of them cannot strand the bucket.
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


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket. A failed delete raises."""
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
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty/delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
