"""delete-bucket-encryption-writes-later-objects-as-sse-s3."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bucket-encryption-writes-later-objects-as-sse-s3"
GROUP = "default-encryption"
SERVICES = ["s3"]

_BEFORE = b"written while the bucket default was SSE-KMS\n"
_AFTER = b"written after the bucket default was deleted\n"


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


def _gone_ok(undo, *gone: str):
    """Wrap ``undo`` so only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain_and_delete(s3, bucket: str) -> None:
    """Delete every object version and marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteBucketEncryption resets the default to SSE-S3 rather than removing it: the config reads
    AES256, a later object is stored AES256, and an object written under SSE-KMS keeps its key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real default-encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    # Registered first so it runs last, after the bucket and its objects are gone.
    _on_cleanup(ctx, _gone_ok(
        lambda: _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-sseres-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _gone_ok(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
            "BucketKeyEnabled": False,
        }]},
    )
    s3.put_object(Bucket=bucket, Key="before.txt", Body=_BEFORE)

    s3.delete_bucket_encryption(Bucket=bucket)
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    defaults = [r["ApplyServerSideEncryptionByDefault"] for r in rules]
    assert defaults == [{"SSEAlgorithm": "AES256"}], (
        f"after DeleteBucketEncryption the bucket default reads {defaults!r}, expected one AES256 rule"
    )

    s3.put_object(Bucket=bucket, Key="after.txt", Body=_AFTER)
    after = s3.head_object(Bucket=bucket, Key="after.txt")
    assert after.get("ServerSideEncryption") == "AES256", (
        f"an object written after the reset is stored with {after.get('ServerSideEncryption')!r}, "
        "expected 'AES256'"
    )
    assert "SSEKMSKeyId" not in after, "an object written after the reset still names a KMS key"

    before = s3.head_object(Bucket=bucket, Key="before.txt")
    assert before.get("ServerSideEncryption") == "aws:kms", (
        f"the object written under SSE-KMS now reports {before.get('ServerSideEncryption')!r}"
    )
    assert before.get("SSEKMSKeyId") == key_arn, (
        "the object written under SSE-KMS no longer names the key it was written with "
        f"(SSEKMSKeyId present: {'SSEKMSKeyId' in before})"
    )

    for name, body in (("before.txt", _BEFORE), ("after.txt", _AFTER)):
        read = s3.get_object(Bucket=bucket, Key=name)["Body"].read()
        assert read == body, f"{name} read back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
