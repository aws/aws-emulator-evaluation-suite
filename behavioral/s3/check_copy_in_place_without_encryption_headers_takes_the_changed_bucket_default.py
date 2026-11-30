"""copy-in-place-without-encryption-headers-takes-the-changed-bucket-default."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-in-place-without-encryption-headers-takes-the-changed-bucket-default"
GROUP = "encryption"
SERVICES = ["s3"]

_BODY = b"region,units\nnorth,12\nsouth,7\n"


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
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_key(ctx, kms) -> str:
    """A symmetric key this check owns; its 7-day scheduled deletion is registered at once."""
    key = kms.create_key(
        Description="sim2real behavioral bucket default encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, _teardown(
        lambda kid=key["KeyId"]: _schedule_key_deletion(kms, KeyId=kid, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return key["Arn"]


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _drop_bucket(s3, name: str) -> None:
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name)
            for o in page.get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": k} for k in keys]})
    s3.delete_bucket(Bucket=name)
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=name, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A changed bucket default leaves existing objects as they were, a copy that names no
    encryption is re-encrypted under the new default, and an explicit header still wins.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    # The key's deletion is registered before the bucket, so it runs after the bucket is gone.
    key_arn = _own_key(ctx, kms)
    bucket = ctx.unique_name("sim2real-behav-cpenc-")
    _make_bucket(ctx, s3, bucket)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="ledger.csv", Body=_BODY)
    before = s3.head_object(Bucket=bucket, Key="ledger.csv")
    assert before.get("ServerSideEncryption") == "AES256", (
        f"an object written under the base default reports {before.get('ServerSideEncryption')!r}"
    )

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                               "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": False,
    }]})
    rule = s3.get_bucket_encryption(Bucket=bucket)[
        "ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert rule == {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}, (
        f"the bucket default reads back as {rule!r}"
    )

    unchanged = s3.head_object(Bucket=bucket, Key="ledger.csv")
    assert unchanged.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in unchanged, (
        "changing the default re-encrypted an existing object: "
        f"{unchanged.get('ServerSideEncryption')!r} {unchanged.get('SSEKMSKeyId')!r}"
    )

    copied = s3.copy_object(
        Bucket=bucket, Key="ledger.csv", CopySource={"Bucket": bucket, "Key": "ledger.csv"},
        MetadataDirective="REPLACE", Metadata={"revision": "2"},
    )
    assert copied.get("ServerSideEncryption") == "aws:kms", (
        f"the in-place copy answered ServerSideEncryption {copied.get('ServerSideEncryption')!r}"
    )
    after = s3.head_object(Bucket=bucket, Key="ledger.csv")
    assert (after.get("ServerSideEncryption"), after.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        "the in-place copy is stored under "
        f"{after.get('ServerSideEncryption')!r} with a key matching the default: "
        f"{after.get('SSEKMSKeyId') == key_arn}"
    )
    assert after.get("Metadata") == {"revision": "2"}, f"copy metadata is {after.get('Metadata')!r}"
    body = s3.get_object(Bucket=bucket, Key="ledger.csv")["Body"].read()
    assert body == _BODY, f"the re-encrypted object reads back {body!r}"

    s3.copy_object(
        Bucket=bucket, Key="pinned.csv", CopySource={"Bucket": bucket, "Key": "ledger.csv"},
        ServerSideEncryption="AES256",
    )
    pinned = s3.head_object(Bucket=bucket, Key="pinned.csv")
    assert pinned.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in pinned, (
        "a copy naming AES256 under an SSE-KMS default is stored as "
        f"{pinned.get('ServerSideEncryption')!r} {pinned.get('SSEKMSKeyId')!r}"
    )
    pinned_body = s3.get_object(Bucket=bucket, Key="pinned.csv")["Body"].read()
    assert pinned_body == _BODY, f"the AES256 copy reads back {pinned_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
