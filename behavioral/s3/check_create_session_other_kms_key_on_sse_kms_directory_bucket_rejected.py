"""create-session-other-kms-key-on-sse-kms-directory-bucket-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-other-kms-key-on-sse-kms-directory-bucket-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

# A directory bucket is placed in one Availability Zone, named by its AZ ID; these are the zone IDs
# that serve directory buckets in each Region, so the literals are Region data, not a pinned Region.
_ZONE_IDS_BY_REGION = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_OTHER_KEY = (
    "InvalidRequest",
    "After an AWS KMS key has been specified for default encryption on a directory bucket, "
    "you can’t change the bucket’s default encryption to use a different KMS key",
)
_BUCKET_KEY_OFF = (
    "InvalidRequest",
    "S3 Bucket Keys must be set to true for server-side encryption with AWS KMS (SSE-KMS).",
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


def _refused(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("Credentials", None)
    raise AssertionError(f"the session request was expected to be refused but succeeded: {answer!r}")


def _own_key(ctx, kms, purpose: str) -> str:
    arn = kms.create_key(
        Description=f"sim2real {purpose}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=arn: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))
    return arn


def _gone(control, data, bucket: str, budget_s: float) -> None:
    """Empty and delete the bucket, then wait until HeadBucket no longer finds it."""
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                data.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            control.head_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("404", "NoSuchBucket"):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the directory bucket still answered HeadBucket after {budget_s}s")
        time.sleep(1)


def _zonal(ctx, control, data) -> str:
    stem = ctx.unique_name("sim2real-cok-").lower().rstrip("-")
    refused = []
    for zone in _ZONE_IDS_BY_REGION.get(ctx.region, ()):
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refused.append(f"{zone}: {exc.response['Error']['Code']}")
            continue
        _on_cleanup(ctx, lambda b=name: _gone(control, data, b, 60.0))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refused!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """On an SSE-KMS directory bucket CreateSession accepts only the bucket's own key with Bucket Keys
    on: another key or BucketKeyEnabled=false is refused, and objects stay under the bucket's key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateSession.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket_key = _own_key(ctx, kms, "directory bucket default key")
    other_key = _own_key(ctx, kms, "unused key")
    bucket = _zonal(ctx, control, data)

    control.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": bucket_key},
            "BucketKeyEnabled": True,
        }]},
    )

    granted = data.create_session(Bucket=bucket, ServerSideEncryption="aws:kms", SSEKMSKeyId=bucket_key)
    assert (granted.get("ServerSideEncryption"), granted.get("SSEKMSKeyId"), granted.get("BucketKeyEnabled")) == (
        "aws:kms", bucket_key, True,
    ), f"a session naming the bucket's key reported {granted.get('ServerSideEncryption')!r}, " \
       f"key matches={granted.get('SSEKMSKeyId') == bucket_key}, bucket key {granted.get('BucketKeyEnabled')!r}"

    got = _refused(lambda: data.create_session(
        Bucket=bucket, ServerSideEncryption="aws:kms", SSEKMSKeyId=other_key))
    assert got == _OTHER_KEY, f"a session naming a different KMS key answered {got!r}"

    got = _refused(lambda: data.create_session(
        Bucket=bucket, ServerSideEncryption="aws:kms", SSEKMSKeyId=bucket_key, BucketKeyEnabled=False))
    assert got == _BUCKET_KEY_OFF, f"a session turning Bucket Keys off answered {got!r}"

    rules = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    keys = [r["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID") for r in rules]
    assert keys == [bucket_key], f"the bucket default names {len(keys)} key(s), matching={keys == [bucket_key]}"

    key = "vault/record.json"
    body = b'{"record": 1}'
    data.put_object(Bucket=bucket, Key=key, Body=body)
    head = data.head_object(Bucket=bucket, Key=key)
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == ("aws:kms", bucket_key), (
        f"the object is stored with {head.get('ServerSideEncryption')!r}, "
        f"under the bucket's key={head.get('SSEKMSKeyId') == bucket_key}"
    )
    read = data.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert read == body, f"the object read back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
