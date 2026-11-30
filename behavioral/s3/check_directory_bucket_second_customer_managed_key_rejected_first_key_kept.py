"""directory-bucket-second-customer-managed-key-rejected-first-key-kept."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-second-customer-managed-key-rejected-first-key-kept"
GROUP = "directory-bucket-encryption"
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


def _symmetric_key(ctx, kms, label: str) -> str:
    """A symmetric customer managed key; its deletion is scheduled when the check ends."""
    meta = kms.create_key(
        Description=f"sim2real directory bucket {label} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, 
        lambda key_id=meta["KeyId"]: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    )
    return meta["Arn"]


def _zonal_bucket(ctx, regional) -> str:
    """Create a directory bucket in an available zone id of the Region, returning its name."""
    listed = ctx.client("ec2").describe_availability_zones(
        Filters=[
            {"Name": "zone-type", "Values": ["availability-zone"]},
            {"Name": "state", "Values": ["available"]},
        ]
    )["AvailabilityZones"]
    stem = ctx.unique_name("sim2real-dbsk-")
    answers = {}
    for zone_id in sorted(z["ZoneId"] for z in listed):
        name = f"{stem}--{zone_id}--x-s3"
        try:
            regional.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
            return name
        except ClientError as exc:
            answers[zone_id] = exc.response["Error"]["Code"]
    raise AssertionError(f"no listed zone id took a directory bucket; answers {answers!r}")


def _remove_bucket(regional, zonal, bucket: str) -> None:
    try:
        for page in zonal.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents") or []:
                zonal.delete_object(Bucket=bucket, Key=item["Key"])
        regional.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _kms_default(key_arn: str) -> dict:
    return {
        "Rules": [
            {
                "ApplyServerSideEncryptionByDefault": {
                    "SSEAlgorithm": "aws:kms",
                    "KMSMasterKeyID": key_arn,
                },
                "BucketKeyEnabled": True,
            }
        ]
    }


def _stored_key(regional, bucket: str):
    rules = regional.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    return [r["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID") for r in rules]


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("a second customer managed key replaced the bucket's first one")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a directory bucket's default is one customer managed key, a different key is refused,
    the first stays the default, restating it is accepted and new objects still use it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    regional = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    zonal = ctx.client("s3")

    first = _symmetric_key(ctx, kms, "first")
    second = _symmetric_key(ctx, kms, "second")
    bucket = _zonal_bucket(ctx, regional)
    _on_cleanup(ctx, lambda: _remove_bucket(regional, zonal, bucket))

    regional.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_kms_default(first))
    deadline = time.monotonic() + 60
    stored = _stored_key(regional, bucket)
    while stored != [first]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the first key never became the default; read {len(stored)} rule(s)")
        time.sleep(2)
        stored = _stored_key(regional, bucket)

    got = _refused(
        lambda: regional.put_bucket_encryption(
            Bucket=bucket, ServerSideEncryptionConfiguration=_kms_default(second)
        )
    )
    assert got == (
        "InvalidRequest",
        "After an AWS KMS key has been specified for default encryption on a directory bucket, "
        "you can\u2019t change the bucket\u2019s default encryption to use a different KMS key",
    ), f"switching to a second key answered {got!r}"
    assert _stored_key(regional, bucket) == [first], "the refused key displaced the first key"

    # The identical document naming the first key is still accepted.
    regional.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_kms_default(first))
    assert _stored_key(regional, bucket) == [first], "restating the first key changed the default"

    zonal.put_object(Bucket=bucket, Key="after-refusal.bin", Body=b"\x00\x01payload")
    head = zonal.head_object(Bucket=bucket, Key="after-refusal.bin")
    assert head.get("ServerSideEncryption") == "aws:kms", head.get("ServerSideEncryption")
    assert head.get("SSEKMSKeyId") == first, (
        "an object written after the refusal was not encrypted under the first key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
