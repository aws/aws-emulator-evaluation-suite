"""directory-bucket-multipart-aes256-header-on-sse-kms-default-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-multipart-aes256-header-on-sse-kms-default-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

# One supported S3 Express One Zone AZ id per Region (Regions and Availability Zones table).
_ZONE_FOR_REGION = {
    "us-east-1": "use1-az5",
    "us-east-2": "use2-az2",
    "us-west-1": "usw1-az1",
    "us-west-2": "usw2-az3",
    "eu-west-1": "euw1-az3",
    "eu-central-1": "euc1-az2",
    "ap-northeast-1": "apne1-az4",
}
_PART = b"\x5a" * (5 * 1024 * 1024)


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


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _rejection(fn) -> tuple:
    """(Code, Message, status) from the refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return (
            exc.response.get("Error", {}).get("Code"),
            exc.response.get("Error", {}).get("Message"),
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
        )
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _pending_keys(s3, bucket: str) -> set:
    keys: set = set()
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.update(u["Key"] for u in page.get("Uploads", []))
    return keys


def _clear_bucket(ctl, s3, bucket: str, budget_s: float) -> None:
    """Abort uploads and remove objects, delete the bucket, then wait for HeadBucket to say 404."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for u in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        ctl.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise
    give_up = time.monotonic() + budget_s
    while True:
        try:
            ctl.head_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"bucket {bucket!r} still exists after its delete")
        time.sleep(2)


def _schedule_key_removal(kms, arn: str) -> None:
    try:
        _schedule_key_deletion(kms, KeyId=arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NotFoundException":
            raise


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A directory bucket whose default is SSE-KMS refuses a CreateMultipartUpload that asks for
    SSE-S3 (AES256), while a header-free upload there gets SSE-KMS and an SSE-S3 twin accepts the
    identical request and stores the object as AES256.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-using-multipart-upload.html
    """
    _FAILED_TEARDOWNS.clear()
    zone = _ZONE_FOR_REGION.get(ctx.region)
    assert zone, f"region {ctx.region!r} has no listed S3 Express One Zone AZ id"
    kms = ctx.client("kms")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    teardown_s = max(30.0, min(90.0, _time_left(ctx) / 4))

    key_arn = kms.create_key(
        Description="sim2real directory bucket SSE-KMS default",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda a=key_arn: _schedule_key_removal(kms, a))

    where = {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }
    stem = ctx.unique_name("sim2real-mpa")
    kms_bucket = f"{stem}k--{zone}--x-s3"
    ctl.create_bucket(Bucket=kms_bucket, CreateBucketConfiguration=where)
    _on_cleanup(ctx, lambda b=kms_bucket: _clear_bucket(ctl, s3, b, teardown_s))
    ctl.put_bucket_encryption(
        Bucket=kms_bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": key_arn,
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )
    s3_bucket = f"{stem}a--{zone}--x-s3"
    ctl.create_bucket(Bucket=s3_bucket, CreateBucketConfiguration=where)
    _on_cleanup(ctx, lambda b=s3_bucket: _clear_bucket(ctl, s3, b, teardown_s))

    # Control on the SSE-KMS bucket: an upload without encryption headers takes the default.
    inherited = s3.create_multipart_upload(Bucket=kms_bucket, Key="inherit/part.bin")
    assert inherited.get("ServerSideEncryption") == "aws:kms", (
        f"a header-free upload reported {inherited.get('ServerSideEncryption')!r}, not 'aws:kms'"
    )

    target = "explicit/aes.bin"
    refused = _rejection(
        lambda: s3.create_multipart_upload(
            Bucket=kms_bucket, Key=target, ServerSideEncryption="AES256"
        )
    )
    assert refused == (
        "InvalidRequest",
        "Session was created with ServerSideEncryption as SSE-KMS but request header specifies"
        " AES256.",
        400,
    ), f"an AES256 header on an SSE-KMS directory bucket answered {refused!r}"
    # The header-free upload is still open, so this listing must name it beside the absent key.
    open_keys = _pending_keys(s3, kms_bucket)
    assert "inherit/part.bin" in open_keys, (
        f"ListMultipartUploads omits the open header-free upload; keys: {sorted(open_keys)!r}"
    )
    assert target not in open_keys, (
        "the refused request left a multipart upload on the SSE-KMS bucket"
    )
    s3.abort_multipart_upload(
        Bucket=kms_bucket, Key="inherit/part.bin", UploadId=inherited["UploadId"]
    )

    accepted = s3.create_multipart_upload(
        Bucket=s3_bucket, Key=target, ServerSideEncryption="AES256"
    )
    assert accepted.get("ServerSideEncryption") == "AES256", (
        f"the SSE-S3 twin reported {accepted.get('ServerSideEncryption')!r} for an AES256 request"
    )
    etag = s3.upload_part(
        Bucket=s3_bucket, Key=target, UploadId=accepted["UploadId"], PartNumber=1, Body=_PART
    )["ETag"]
    s3.complete_multipart_upload(
        Bucket=s3_bucket,
        Key=target,
        UploadId=accepted["UploadId"],
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    stored = s3.head_object(Bucket=s3_bucket, Key=target)
    assert stored.get("ServerSideEncryption") == "AES256", (
        f"the twin's object reads {stored.get('ServerSideEncryption')!r}, expected 'AES256'"
    )
    assert "SSEKMSKeyId" not in stored, "an AES256 object on the twin names a KMS key"
    assert stored.get("ContentLength") == len(_PART), (
        f"the twin's object holds {stored.get('ContentLength')!r} bytes, expected {len(_PART)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
