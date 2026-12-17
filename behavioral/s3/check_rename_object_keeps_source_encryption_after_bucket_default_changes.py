"""rename-object-keeps-source-encryption-after-bucket-default-changes."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-object-keeps-source-encryption-after-bucket-default-changes"
GROUP = "encryption"
SERVICES = ["s3"]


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


def _swallow_missing(undo, *codes: str):
    """Run ``undo()`` at cleanup; any error other than the named not-found codes raises."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return runner


def _refused(fn):
    """(code, HTTP status, message) of the error ``fn`` raises; raises if ``fn`` succeeds."""
    try:
        ok = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode"), \
            err.get("Message")
    raise AssertionError(f"expected the call to fail, but it returned {ok!r}")


def _clear(s3, bucket: str) -> None:
    """Delete every object left in the directory bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])


def _directory_bucket(ctx, control, prefix: str) -> str:
    """Create a directory bucket in the first zone of the Region that accepts one.

    The zones come from the target's own DescribeAvailabilityZones, so no Region list is assumed.
    """
    zones = ctx.client("ec2").describe_availability_zones(Filters=[
        {"Name": "zone-type", "Values": ["availability-zone"]},
        {"Name": "state", "Values": ["available"]},
    ])["AvailabilityZones"]
    zone_ids = [z["ZoneId"] for z in zones if z.get("ZoneId")]
    assert zone_ids, f"Region {ctx.region!r} lists no available Availability Zone id"
    stem = ctx.unique_name(prefix).lower()
    declined = {}
    for zone in zone_ids:
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            declined[zone] = exc.response["Error"]["Code"]
            continue
        _on_cleanup(ctx, _swallow_missing(lambda b=name: control.delete_bucket(Bucket=b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone in {ctx.region!r} accepted a directory bucket: {declined!r}")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Renaming an SSE-S3 object keeps SSE-S3 after the directory bucket's default turns to
    SSE-KMS, while a new upload takes the KMS default; the old key is gone and the bytes move.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RenameObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")

    key = kms.create_key(Description="sim2real directory bucket default key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = key["Arn"]
    # Registered first so it runs last, after the bucket that uses the key is deleted.
    _on_cleanup(ctx, _swallow_missing(
        lambda kid=key["KeyId"]: _schedule_key_deletion_checked(kms, KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))

    bucket = _directory_bucket(ctx, control, "sim2real-rnenc-")
    _on_cleanup(ctx, _swallow_missing(lambda: _clear(s3, bucket), "NoSuchBucket"))

    original = b"written while the bucket default was SSE-S3\n"
    s3.put_object(Bucket=bucket, Key="before/report.txt", Body=original)
    first = s3.head_object(Bucket=bucket, Key="before/report.txt")
    assert first.get("ServerSideEncryption") == "AES256", (
        f"an upload under the initial default reports {first.get('ServerSideEncryption')!r}"
    )

    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                               "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": True,
    }]})
    stored = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    default = stored["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert (default.get("SSEAlgorithm"), default.get("KMSMasterKeyID")) == ("aws:kms", key_arn), (
        f"the bucket default reads back as {default.get('SSEAlgorithm')!r} with a key that "
        f"{'matches' if default.get('KMSMasterKeyID') == key_arn else 'does not match'} the one set"
    )

    # A zonal session carries the bucket default it was created under, so open a new one.
    s3 = ctx.client("s3", config=Config(s3={"addressing_style": "virtual"}))
    s3.put_object(Bucket=bucket, Key="after/fresh.txt", Body=b"written under the KMS default\n")
    fresh = s3.head_object(Bucket=bucket, Key="after/fresh.txt")
    assert (fresh.get("ServerSideEncryption"), fresh.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"a new upload reports {fresh.get('ServerSideEncryption')!r}; its key "
        f"{'matches' if fresh.get('SSEKMSKeyId') == key_arn else 'does not match'} the default"
    )

    s3.rename_object(Bucket=bucket, Key="moved/report.txt",
                     RenameSource="before/report.txt")
    moved = s3.head_object(Bucket=bucket, Key="moved/report.txt")
    assert (moved.get("ServerSideEncryption"), moved.get("SSEKMSKeyId")) == ("AES256", None), (
        f"the renamed object reports {moved.get('ServerSideEncryption')!r} "
        f"(KMS key present: {moved.get('SSEKMSKeyId') is not None}); expected AES256 kept"
    )
    body = s3.get_object(Bucket=bucket, Key="moved/report.txt")["Body"].read()
    assert body == original, f"the renamed object holds {body!r}, expected {original!r}"

    old = _refused(lambda: s3.get_object(Bucket=bucket, Key="before/report.txt"))
    assert old == ("NoSuchKey", 404, "The specified key does not exist."), (
        f"reading the source key after the rename answered {old!r}"
    )

    keys = sorted(item["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket) for item in page.get("Contents", []))
    assert keys == ["after/fresh.txt", "moved/report.txt"], f"the bucket lists {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
