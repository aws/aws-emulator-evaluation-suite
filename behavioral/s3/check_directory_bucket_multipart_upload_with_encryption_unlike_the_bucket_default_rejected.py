"""directory-bucket-multipart-upload-with-encryption-unlike-the-bucket-default-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-multipart-upload-with-encryption-unlike-the-bucket-default-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_KMS_AGAINST_S3 = (
    "InvalidRequest",
    "Session was created with ServerSideEncryption as AES256 but request header specifies SSE-KMS.",
)
_S3_AGAINST_KMS = (
    "InvalidRequest",
    "Session was created with ServerSideEncryption as SSE-KMS but request header specifies AES256.",
)


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _directory_bucket(ctx, control, zone_ids) -> tuple:
    """A directory bucket in the first of ``zone_ids`` that accepts one; (name, zone id)."""
    base = ctx.unique_name("sim2real-dmpu")
    refusals = []
    for zone_id in zone_ids:
        name = f"{base}--{zone_id}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            })
        except ClientError as exc:
            refusals.append((zone_id, exc.response["Error"]["Code"]))
            continue
        _on_cleanup(ctx, _teardown(lambda n=name: control.delete_bucket(Bucket=n), "NoSuchBucket"))
        return name, zone_id
    raise AssertionError(f"no Availability Zone accepted a directory bucket: {refusals!r}")


def _upload_keys(s3, bucket: str) -> list:
    """Keys of the bucket's in-progress multipart uploads, one entry per upload."""
    keys = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.extend(up["Key"] for up in page.get("Uploads", []))
    return sorted(keys)


def _start(ctx, s3, bucket: str, key: str, **sse) -> dict:
    started = s3.create_multipart_upload(Bucket=bucket, Key=key, **sse)
    _on_cleanup(ctx, _teardown(
        lambda u=started["UploadId"]: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=u),
        "NoSuchUpload", "NoSuchBucket"))
    return started


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses CreateMultipartUpload whose SSE headers differ from its default
    (SSE-KMS under SSE-S3, AES256 under SSE-KMS), starting no upload; the same request sent to a
    twin bucket whose default it matches starts one."""
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    key_id = kms.create_key(
        Description="sim2real directory bucket default encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered before the buckets, so it runs after both are deleted.
    _on_cleanup(ctx, lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7))
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    s3_default, zone_id = _directory_bucket(ctx, control, sorted(z["ZoneId"] for z in zones))
    kms_default, _ = _directory_bucket(ctx, control, [zone_id])
    # Set before any object call, so the first session on this bucket opens under SSE-KMS.
    control.put_bucket_encryption(Bucket=kms_default, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_id},
        "BucketKeyEnabled": True,
    }]})
    rule = control.get_bucket_encryption(Bucket=kms_default)["ServerSideEncryptionConfiguration"]
    assert rule["Rules"][0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms", (
        f"the twin bucket's default encryption reads {rule!r}"
    )
    kms_headers = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_id}

    ok = _start(ctx, s3, s3_default, "aes.bin", ServerSideEncryption="AES256")
    assert ok.get("ServerSideEncryption") == "AES256", (
        f"AES256 headers under the SSE-S3 default reported {ok.get('ServerSideEncryption')!r}"
    )
    got = _refusal(lambda: s3.create_multipart_upload(Bucket=s3_default, Key="kms.bin", **kms_headers))
    assert got == _KMS_AGAINST_S3, f"SSE-KMS headers under an SSE-S3 default gave {got!r}"

    ok = _start(ctx, s3, kms_default, "kms.bin", **kms_headers)
    assert (ok.get("ServerSideEncryption"), ok.get("SSEKMSKeyId")) == ("aws:kms", key_id), (
        f"SSE-KMS headers under the SSE-KMS default reported {ok.get('ServerSideEncryption')!r} "
        f"with {'the bucket key' if ok.get('SSEKMSKeyId') == key_id else 'another key'}"
    )
    got = _refusal(lambda: s3.create_multipart_upload(
        Bucket=kms_default, Key="aes.bin", ServerSideEncryption="AES256"))
    assert got == _S3_AGAINST_KMS, f"AES256 headers under an SSE-KMS default gave {got!r}"

    for bucket, want in ((s3_default, ["aes.bin"]), (kms_default, ["kms.bin"])):
        keys = _upload_keys(s3, bucket)
        assert keys == want, (
            f"in-progress uploads are under {keys!r}; expected only the accepted {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
