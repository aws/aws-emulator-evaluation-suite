"""update-object-encryption-on-directory-bucket-object-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-on-directory-bucket-object-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

# Region-pinned: Availability Zone IDs the S3 User Guide lists as hosting directory buckets.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az5",
    "us-east-2": "use2-az2",
    "us-west-2": "usw2-az3",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az4",
}

_BODY = b"ledger line 0001: opening balance carried forward\n"

_DIRECTORY_MESSAGE = "This Put Encryption operation is not supported for S3 directory buckets."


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


def _refusal(call) -> tuple:
    """Return ``(code, message)`` of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse; answer: {answer!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _empty_then_delete(lister, deleter, bucket: str) -> None:
    keys = [o["Key"] for page in lister.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    for key in keys:
        deleter.delete_object(Bucket=bucket, Key=key)
    deleter.delete_bucket(Bucket=bucket)


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        _schedule_key_deletion(kms, **kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _own_key(ctx, kms) -> str:
    """A symmetric key this check owns; its deletion is scheduled after everything else."""
    arn = kms.create_key(
        Description="sim2real object re-encryption target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _drop(
        lambda k=arn: _schedule_key_deletion_checked(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    return arn


def _head_until(s3, bucket: str, key: str, settled, ctx) -> dict:
    """Poll HeadObject until ``settled(head)`` holds; raise with the last head otherwise."""
    deadline = time.monotonic() + max(10.0, min(60.0, ctx.time_left() - 60.0))
    while True:
        head = s3.head_object(Bucket=bucket, Key=key)
        if settled(head):
            return head
        if time.monotonic() > deadline:
            raise AssertionError(f"object {key!r} never reached the expected state: {head!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption re-keys an SSE-S3 object in a general purpose bucket, but refuses an
    S3 Express One Zone object in a directory bucket and leaves its encryption and bytes intact.
    """
    _FAILED_TEARDOWNS.clear()
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no directory-bucket Availability Zone ID is listed for region {ctx.region!r}"
    s3 = ctx.client("s3")
    s3_bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    kms = ctx.client("kms")

    key_arn = _own_key(ctx, kms)
    key_name = "ledger/opening.txt"

    general = ctx.unique_name("sim2real-uoe-gp-")
    general_config = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        general_config["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=general, CreateBucketConfiguration=general_config)
    _on_cleanup(ctx, _drop(lambda b=general: _empty_then_delete(s3, s3, b), "NoSuchBucket"))

    directory = f"{ctx.unique_name('sim2real-uoe-dir-')}--{zone}--x-s3"
    s3_bucket_ops.create_bucket(
        Bucket=directory,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    )
    _on_cleanup(ctx, _drop(
        lambda b=directory: _empty_then_delete(s3, s3_bucket_ops, b), "NoSuchBucket"))

    for bucket in (general, directory):
        s3.put_object(Bucket=bucket, Key=key_name, Body=_BODY, ServerSideEncryption="AES256")

    # Positive control: the same request against a general purpose bucket object re-keys it.
    request = {"SSEKMS": {"KMSKeyArn": key_arn}}
    s3.update_object_encryption(Bucket=general, Key=key_name, ObjectEncryption=request)
    rekeyed = _head_until(s3, general, key_name,
                          lambda h: h.get("ServerSideEncryption") == "aws:kms", ctx)
    assert rekeyed.get("SSEKMSKeyId") == key_arn, (
        f"general purpose object re-keyed to {rekeyed.get('SSEKMSKeyId')!r}, not the check's key"
    )

    dir_head = s3.head_object(Bucket=directory, Key=key_name)
    assert dir_head.get("StorageClass") == "EXPRESS_ONEZONE", (
        f"directory bucket object reports storage class {dir_head.get('StorageClass')!r}"
    )

    got = _refusal(lambda: s3.update_object_encryption(
        Bucket=directory, Key=key_name, ObjectEncryption=request))
    expected = ("NotImplemented", _DIRECTORY_MESSAGE)
    assert got == expected, (
        f"re-keying an S3 Express One Zone object should be refused as "
        f"('NotImplemented', {_DIRECTORY_MESSAGE!r}); got {got!r}"
    )

    after = s3.head_object(Bucket=directory, Key=key_name)
    assert after.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in after, (
        f"the refused request changed the directory object's encryption: "
        f"{after.get('ServerSideEncryption')!r} / {after.get('SSEKMSKeyId')!r}"
    )
    body = s3.get_object(Bucket=directory, Key=key_name)["Body"].read()
    assert body == _BODY, f"directory object bytes changed after the refusal: {body[:80]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
