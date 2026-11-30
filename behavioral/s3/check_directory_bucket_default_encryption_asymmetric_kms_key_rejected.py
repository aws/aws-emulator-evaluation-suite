"""directory-bucket-default-encryption-asymmetric-kms-key-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-default-encryption-asymmetric-kms-key-rejected"
GROUP = "directory-bucket-encryption"
SERVICES = ["s3"]

_BODY = b"directory bucket payload under its default key\n"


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


def _control_client(ctx):
    """Bucket-level calls on a directory bucket go to the Regional endpoint without a session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _key(ctx, kms, spec: str) -> str:
    """A customer managed ENCRYPT_DECRYPT key of ``spec``; deletion scheduled at cleanup."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description="sim2real directory bucket default encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, 
        lambda key_id=meta["KeyId"]: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    )
    return meta["Arn"]


def _directory_bucket(ctx, ec2, control) -> str:
    """A directory bucket in the first available Availability Zone id that accepts one."""
    zones = ec2.describe_availability_zones(
        Filters=[
            {"Name": "zone-type", "Values": ["availability-zone"]},
            {"Name": "state", "Values": ["available"]},
        ]
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, "the Region lists no available Availability Zone id"
    stem = ctx.unique_name("sim2real-dbek-")
    refused = {}
    for zone_id in zone_ids:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refused[zone_id] = exc.response["Error"]["Code"]
            continue
        return name
    raise AssertionError(f"no Availability Zone id accepted a directory bucket: {refused!r}")


def _empty_and_delete(control, data, bucket: str) -> None:
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the asymmetric key was accepted as the bucket's default key")


def _default_rule(control, bucket: str) -> dict:
    rules = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected one default encryption rule, read {rules!r}"
    return rules[0]


def _sse_kms(key_arn: str) -> dict:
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A directory bucket refuses an asymmetric KMS key as its SSE-KMS default and keeps SSE-S3;
    a symmetric key is then accepted and encrypts the objects written to the bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    control = _control_client(ctx)
    data = ctx.client("s3")

    asymmetric = _key(ctx, kms, "RSA_2048")
    symmetric = _key(ctx, kms, "SYMMETRIC_DEFAULT")

    bucket = _directory_bucket(ctx, ctx.client("ec2"), control)
    _on_cleanup(ctx, lambda: _empty_and_delete(control, data, bucket))

    before = _default_rule(control, bucket)
    assert before["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256", (
        f"a new directory bucket should default to SSE-S3; read {before!r}"
    )

    # The asymmetric key goes first: a directory bucket keeps one customer managed key for life.
    code, message = _refusal(
        lambda: control.put_bucket_encryption(
            Bucket=bucket, ServerSideEncryptionConfiguration=_sse_kms(asymmetric)
        )
    )
    # The message closes with the KMS request that refused the data key, whose id varies.
    sentence, _, origin = message.partition(" (Service: ")
    assert (code, sentence) == (
        "InvalidRequest",
        "You cannot generate a data key with an asymmetric CMK",
    ), f"an asymmetric default key answered {(code, message)!r}"
    assert origin.startswith("Kms, Status Code: 400,"), (
        f"the refusal should name KMS as the service that refused the data key: {message!r}"
    )
    unchanged = _default_rule(control, bucket)
    assert unchanged == before, f"the refused key changed the default encryption to {unchanged!r}"

    control.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_sse_kms(symmetric))
    deadline = time.monotonic() + 60
    applied = _default_rule(control, bucket)
    while applied["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID") != symmetric:
        if time.monotonic() > deadline:
            raise AssertionError(f"the symmetric default key never read back; last {applied!r}")
        time.sleep(2)
        applied = _default_rule(control, bucket)
    assert applied["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms", applied

    data.put_object(Bucket=bucket, Key="encrypted.txt", Body=_BODY)
    head = data.head_object(Bucket=bucket, Key="encrypted.txt")
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == ("aws:kms", symmetric), (
        f"the object was stored under {(head.get('ServerSideEncryption'), head.get('SSEKMSKeyId'))!r}"
    )
    got = data.get_object(Bucket=bucket, Key="encrypted.txt")["Body"].read()
    assert got == _BODY, f"the object read back {len(got)} bytes that differ from what was written"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
