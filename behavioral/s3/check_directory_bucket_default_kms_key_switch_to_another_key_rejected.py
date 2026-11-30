"""directory-bucket-default-kms-key-switch-to-another-key-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-default-kms-key-switch-to-another-key-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_SWITCH_REFUSED = (
    400,
    "InvalidRequest",
    "After an AWS KMS key has been specified for default encryption on a directory bucket, you "
    "can’t change the bucket’s default encryption to use a different KMS key",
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


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup for ``undo()`` that tolerates only ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn):
    """(status, code, message) that ``fn`` is refused with; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"].get("Code"),
                exc.response["Error"].get("Message"))
    raise AssertionError(f"expected the request to be refused, but it was accepted: {reply!r}")


def _sse_kms(key_arn: str) -> dict:
    # Directory buckets require S3 Bucket Keys whenever the default is SSE-KMS.
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
                       "BucketKeyEnabled": True}]}


def _default_key(control, bucket: str):
    rule = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
    return rule["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID")


def _default_key_once_set(ctx, control, bucket: str, key_arn: str):
    """The default's key, read until it is ``key_arn`` or the bounded poll gives up."""
    deadline = time.monotonic() + max(10.0, min(30.0, _time_left(ctx) - 30.0))
    while True:
        current = _default_key(control, bucket)
        if current == key_arn or time.monotonic() > deadline:
            return current
        time.sleep(1)


def _empty_directory_bucket(data, control, bucket: str) -> None:
    """Delete the objects with the session client and the bucket with the control client."""
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Once a directory bucket's SSE-KMS default names a key, a switch to a different key is refused;
    restating the same key is accepted and new objects keep being encrypted under the first key.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")

    keys = []
    for label in ("first", "second"):
        arn = kms.create_key(KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
                             Description=f"sim2real directory default {label}",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
        _on_cleanup(ctx, _teardown(lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7),
                                 "NotFoundException"))
        keys.append(arn)
    first, second = keys

    zone_ids = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    stem = ctx.unique_name("sim2real-dirkey")
    bucket, declined = None, {}
    for zone_id in zone_ids:
        candidate = f"{stem}--{zone_id}--x-s3"
        try:
            control.create_bucket(Bucket=candidate, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}})
        except ClientError as exc:
            # A zone without directory-bucket support refuses the name; try the next zone.
            if exc.response["Error"]["Code"] != "InvalidBucketName":
                raise
            declined[zone_id] = exc.response["Error"]["Code"]
            continue
        bucket = candidate
        _on_cleanup(ctx, _teardown(lambda b=candidate: _empty_directory_bucket(data, control, b), "NoSuchBucket"))
        break
    assert bucket, f"no available zone accepted a directory bucket; refusals {declined!r}"

    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse_kms(first))
    assert _default_key_once_set(ctx, control, bucket, first) == first, (
        "the directory bucket default does not name the first key"
    )
    before = data.put_object(Bucket=bucket, Key="before-switch.txt", Body=b"written under the first key\n")
    assert (before.get("ServerSideEncryption"), before.get("SSEKMSKeyId") == first) == ("aws:kms", True), (
        f"the first object reports {before.get('ServerSideEncryption')!r}; "
        f"key is the first: {before.get('SSEKMSKeyId') == first}"
    )
    stored = data.head_object(Bucket=bucket, Key="before-switch.txt")
    assert (stored.get("ServerSideEncryption"), stored.get("SSEKMSKeyId") == first) == ("aws:kms", True), (
        f"the first object reads back as {stored.get('ServerSideEncryption')!r}; "
        f"key is the first: {stored.get('SSEKMSKeyId') == first}"
    )

    refused = _rejection(lambda: control.put_bucket_encryption(
        Bucket=bucket, ServerSideEncryptionConfiguration=_sse_kms(second)))
    assert refused == _SWITCH_REFUSED, f"switching the default to another key answered {refused!r}"
    assert _default_key(control, bucket) == first, "the refused switch still changed the default key"

    restated = control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse_kms(first))
    assert restated["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"restating the first key answered HTTP {restated['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert _default_key(control, bucket) == first, "restating the first key left a different default key"
    after = data.put_object(Bucket=bucket, Key="after-switch.txt", Body=b"written after the refused switch\n")
    assert (after.get("ServerSideEncryption"), after.get("SSEKMSKeyId") == first) == ("aws:kms", True), (
        f"the later object reports {after.get('ServerSideEncryption')!r}; "
        f"key is the first: {after.get('SSEKMSKeyId') == first}"
    )
    later = data.head_object(Bucket=bucket, Key="after-switch.txt")
    assert (later.get("ServerSideEncryption"), later.get("SSEKMSKeyId") == first) == ("aws:kms", True), (
        f"the later object reads back as {later.get('ServerSideEncryption')!r}; "
        f"key is the first: {later.get('SSEKMSKeyId') == first}"
    )
    head = data.head_object(Bucket=bucket, Key="before-switch.txt")
    assert head.get("SSEKMSKeyId") == first, "the object written before the refused switch changed keys"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
