"""directory-bucket-multipart-kms-header-on-sse-s3-default-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-multipart-kms-header-on-sse-s3-default-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

# Supported S3 Express One Zone AZ ids, from the Regions and Availability Zones table.
_EXPRESS_ZONES = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-1": "usw1-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az1",
    "ap-southeast-1": "apse1-az1",
    "ap-southeast-2": "apse2-az1",
}
_BODY = b"k" * (5 * 1024 * 1024)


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


def _refusal(fn) -> tuple:
    """(Code, Message, HTTP status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _uploads(s3, bucket: str) -> list:
    """Every in-progress multipart upload of ``bucket``, as (Key, UploadId)."""
    found = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        found.extend((u["Key"], u["UploadId"]) for u in page.get("Uploads", []))
    return found


def _drop_bucket(ctl, s3, bucket: str, deadline: float) -> None:
    """Abort uploads, delete objects, delete the bucket and wait until HeadBucket answers 404."""
    try:
        for key, upload_id in _uploads(s3, bucket):
            s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        ctl.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise
    while True:
        try:
            ctl.head_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"directory bucket still answers HeadBucket: {bucket!r}")
        time.sleep(2)


def _retire_key(kms, key_id: str) -> None:
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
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
    """A directory bucket refuses a CreateMultipartUpload asking for SSE-KMS while its default is
    SSE-S3; on a twin whose default names that key the identical request succeeds and the object
    is stored under it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-using-multipart-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    zone = _EXPRESS_ZONES.get(ctx.region)
    assert zone, f"no S3 Express One Zone AZ id is listed for region {ctx.region!r}"
    kms = ctx.client("kms")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")

    key_id = kms.create_key(
        Description="sim2real directory bucket default encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=key_id: _retire_key(kms, k))

    placement = {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }
    budget = max(30.0, min(90.0, _time_left(ctx) / 4))
    base = ctx.unique_name("sim2real-mpk")
    twin = f"{base}k--{zone}--x-s3"
    ctl.create_bucket(Bucket=twin, CreateBucketConfiguration=placement)
    _on_cleanup(ctx, lambda b=twin: _drop_bucket(ctl, s3, b, time.monotonic() + budget))
    ctl.put_bucket_encryption(
        Bucket=twin,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": key_id,
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )
    bucket = f"{base}s--{zone}--x-s3"
    ctl.create_bucket(Bucket=bucket, CreateBucketConfiguration=placement)
    _on_cleanup(ctx, lambda b=bucket: _drop_bucket(ctl, s3, b, time.monotonic() + budget))

    # Positive control: no encryption headers inherit the SSE-S3 default.
    plain_key = "control/plain.bin"
    plain = s3.create_multipart_upload(Bucket=bucket, Key=plain_key)
    assert plain.get("ServerSideEncryption") == "AES256", (
        f"a header-free upload reported {plain.get('ServerSideEncryption')!r}, expected 'AES256'"
    )

    kms_key = "kms/object.bin"
    request = {
        "Bucket": bucket,
        "Key": kms_key,
        "ServerSideEncryption": "aws:kms",
        "SSEKMSKeyId": key_id,
    }
    code, message, status = _refusal(lambda: s3.create_multipart_upload(**request))
    assert (code, message, status) == (
        "InvalidRequest",
        "Session was created with ServerSideEncryption as AES256 but request header specifies"
        " SSE-KMS.",
        400,
    ), f"SSE-KMS headers on an SSE-S3 directory bucket answered {(code, message, status)!r}"
    # One listing while the control upload is still open: it must show the control and not the
    # refused key, so an empty listing cannot pass as absence.
    pending = _uploads(s3, bucket)
    assert (plain_key, plain["UploadId"]) in pending, (
        f"ListMultipartUploads does not show the open header-free upload; keys: "
        f"{sorted(k for k, _ in pending)!r}"
    )
    stray = [k for k, _ in pending if k == kms_key]
    assert stray == [], f"the refused request left an upload behind: {stray!r}"
    s3.abort_multipart_upload(Bucket=bucket, Key=plain_key, UploadId=plain["UploadId"])

    started = s3.create_multipart_upload(**{**request, "Bucket": twin})
    assert started.get("ServerSideEncryption") == "aws:kms", (
        f"the twin's matching request reported {started.get('ServerSideEncryption')!r}"
    )
    upload_id = started["UploadId"]
    part = s3.upload_part(
        Bucket=twin, Key=kms_key, UploadId=upload_id, PartNumber=1, Body=_BODY
    )
    s3.complete_multipart_upload(
        Bucket=twin,
        Key=kms_key,
        UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    head = s3.head_object(Bucket=twin, Key=kms_key)
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"the completed object reads {head.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )
    assert head.get("SSEKMSKeyId") == key_id, (
        "the completed object names a different key than the bucket default: "
        f"{'absent' if head.get('SSEKMSKeyId') is None else 'another key'}"
    )
    assert head.get("ContentLength") == len(_BODY), (
        f"the completed object holds {head.get('ContentLength')!r} bytes, expected {len(_BODY)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
