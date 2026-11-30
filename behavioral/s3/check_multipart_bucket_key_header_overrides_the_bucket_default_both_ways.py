"""multipart-bucket-key-header-overrides-the-bucket-default-both-ways."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-bucket-key-header-overrides-the-bucket-default-both-ways"
GROUP = "multipart-encryption"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "multipart-bucket-key"}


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
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_key(ctx) -> str:
    """A symmetric KMS key owned by the check; its deletion is scheduled after the bucket is gone."""
    kms = ctx.client("kms")
    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-mpu-bucket-key-"),
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    _on_cleanup(ctx, _teardown(
        lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"]


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; raises on anything left."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _set_default(s3, bucket: str, key_arn: str, bucket_key: bool) -> None:
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn,
            },
            "BucketKeyEnabled": bucket_key,
        }]},
    )


def _assert_default(s3, bucket: str, key_arn: str, bucket_key: bool) -> None:
    """The bucket's default rule reads back unchanged by the object-level headers sent under it."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"the bucket default holds {len(rules)} rules, expected 1"
    by_default = rules[0].get("ApplyServerSideEncryptionByDefault", {})
    assert by_default.get("SSEAlgorithm") == "aws:kms", (
        f"the bucket default algorithm reads back {by_default.get('SSEAlgorithm')!r}, expected 'aws:kms'"
    )
    assert by_default.get("KMSMasterKeyID") == key_arn, (
        "the bucket default names a different KMS key than the one PutBucketEncryption set"
    )
    assert rules[0].get("BucketKeyEnabled") is bucket_key, (
        f"the bucket default BucketKeyEnabled reads back {rules[0].get('BucketKeyEnabled')!r}, "
        f"expected {bucket_key!r}"
    )


def _upload(s3, bucket: str, key: str, body: bytes, **sse) -> dict:
    """One multipart upload of ``body`` in a single part; returns the three responses."""
    started = s3.create_multipart_upload(Bucket=bucket, Key=key, **sse)
    upload_id = started["UploadId"]
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    return {"create": started, "part": part, "complete": done}


def _object_state(s3, bucket: str, key: str) -> tuple:
    head = s3.head_object(Bucket=bucket, Key=key)
    return head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A multipart upload's bucket-key header turns the S3 Bucket Key on or off for that object
    against the bucket default either way; without it the object takes the default in force.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/configuring-bucket-key-object.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    key_arn = _make_key(ctx)

    bucket = ctx.unique_name("sim2real-mpu-bk-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    kms_header = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_arn}
    bodies = {name: f"{name} payload for the bucket key\n".encode() * 64
              for name in ("inherit-off", "header-on", "header-off", "inherit-on")}

    # Default: SSE-KMS under the check's key with the bucket key OFF.
    _set_default(s3, bucket, key_arn, False)
    inherit_off = _upload(s3, bucket, "inherit-off", bodies["inherit-off"])
    header_on = _upload(s3, bucket, "header-on", bodies["header-on"],
                        BucketKeyEnabled=True, **kms_header)
    # A header-on upload under default OFF leaves the default OFF.
    _assert_default(s3, bucket, key_arn, False)

    # Default flipped to bucket key ON.
    _set_default(s3, bucket, key_arn, True)
    header_off = _upload(s3, bucket, "header-off", bodies["header-off"],
                         BucketKeyEnabled=False, **kms_header)
    inherit_on = _upload(s3, bucket, "inherit-on", bodies["inherit-on"])
    # A header-off upload under default ON leaves the default ON.
    _assert_default(s3, bucket, key_arn, True)

    # The header on CreateMultipartUpload is what each response of the upload reports.
    for name, resp, want in (("header-on", header_on, True), ("inherit-on", inherit_on, True)):
        seen = [resp[step].get("BucketKeyEnabled") for step in ("create", "part", "complete")]
        assert seen == [want, want, want], (
            f"{name}: BucketKeyEnabled on create/part/complete was {seen!r}, expected {want!r} on each"
        )
    for name, resp in (("inherit-off", inherit_off), ("header-off", header_off)):
        seen = [resp[step].get("BucketKeyEnabled") for step in ("create", "part", "complete")]
        assert seen == [None, None, None], (
            f"{name}: an upload without a bucket key must omit BucketKeyEnabled, got {seen!r}"
        )

    # Independent read of each stored object: algorithm, key and bucket key.
    expected = {
        "inherit-off": ("aws:kms", key_arn, None),
        "header-on": ("aws:kms", key_arn, True),
        "header-off": ("aws:kms", key_arn, None),
        "inherit-on": ("aws:kms", key_arn, True),
    }
    for name, want in expected.items():
        got = _object_state(s3, bucket, name)
        assert got[0] == want[0] and got[2] == want[2], (
            f"{name}: HeadObject reported SSE {got[0]!r} and BucketKeyEnabled {got[2]!r}, "
            f"expected {want[0]!r} and {want[2]!r}"
        )
        assert got[1] == want[1], f"{name}: HeadObject named a different KMS key than the check's own"

    # Every object decrypts to exactly the bytes uploaded.
    for name, body in bodies.items():
        got = s3.get_object(Bucket=bucket, Key=name)
        data = got["Body"].read()
        assert hashlib.sha256(data).hexdigest() == hashlib.sha256(body).hexdigest(), (
            f"{name}: GetObject returned {len(data)} bytes that differ from the {len(body)} uploaded"
        )
        assert got.get("BucketKeyEnabled") == expected[name][2], (
            f"{name}: GetObject reported BucketKeyEnabled {got.get('BucketKeyEnabled')!r}, "
            f"expected {expected[name][2]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
