"""put-object-sse-s3-header-in-kms-session-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sse-s3-header-in-kms-session-rejected"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# Directory-bucket zones of us-west-2 per the guide's Endpoints table, as account-independent IDs.
_ZONE_IDS = ("usw2-az1", "usw2-az3", "usw2-az4")
_MISMATCH = "Session was created with ServerSideEncryption as SSE-KMS but request header specifies AES256."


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


def _bucket_client(ctx):
    """Bucket-level calls on a directory bucket go out without an S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _code_and_message(fn):
    """(Error.Code, Error.Message) of the refusal ``fn`` meets; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer.get('ETag')!r}")


def _missing(s3, bucket: str, key: str) -> bool:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return True
        raise
    return False


def _retire_key(kms, key_arn: str) -> None:
    try:
        _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _purge_and_delete(ctx, buckets, s3, name: str) -> None:
    """Delete every object and the bucket, then poll HeadBucket until it is gone."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=entry["Key"])
    try:
        buckets.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    stop = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 10.0))
    while True:
        try:
            buckets.head_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("404", "NoSuchBucket"):
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"directory bucket {name!r} is still found after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a session that carries the bucket's SSE-KMS default, a PutObject naming AES256 is refused
    and writes nothing; the same request succeeds in a session created with SSE-S3.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateSession.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    buckets = _bucket_client(ctx)
    s3 = ctx.client("s3")

    key_arn = kms.create_key(
        Description="sim2real key for a directory bucket's SSE-KMS default",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda arn=key_arn: _retire_key(kms, arn))

    stem, bucket, refusals = ctx.unique_name("sim2real-kms-"), None, []
    for zone_id in _ZONE_IDS:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            buckets.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            refusals.append(exc.response["Error"]["Code"])
            continue
        _on_cleanup(ctx, lambda n=name: _purge_and_delete(ctx, buckets, s3, n))
        bucket = name
        break
    assert bucket is not None, f"every zone in {_ZONE_IDS!r} refused the directory bucket: {refusals!r}"

    buckets.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": True,
    }]})

    s3.put_object(Bucket=bucket, Key="control", Body=b"no header")
    control = s3.head_object(Bucket=bucket, Key="control")
    assert control.get("ServerSideEncryption") == "aws:kms", (
        f"a header-less write in the default session got {control.get('ServerSideEncryption')!r}, "
        "expected aws:kms"
    )

    got = _code_and_message(lambda: s3.put_object(
        Bucket=bucket, Key="contradicts-session", Body=b"aes header", ServerSideEncryption="AES256"))
    assert got == ("InvalidRequest", _MISMATCH), (
        f"an AES256 header in an SSE-KMS session gave {got!r}, expected ('InvalidRequest', {_MISMATCH!r})"
    )
    assert _missing(s3, bucket, "contradicts-session"), "the refused PutObject left an object behind"

    # The same request, sent in a session whose own setting is SSE-S3 (a client of its own).
    aes = ctx.client("s3", config=Config(tcp_keepalive=True))
    aes.meta.events.register(
        "provide-client-params.s3.CreateSession",
        lambda params, **_: params.update(ServerSideEncryption="AES256"),
    )
    aes.put_object(Bucket=bucket, Key="contradicts-session", Body=b"aes header", ServerSideEncryption="AES256")
    stored = s3.head_object(Bucket=bucket, Key="contradicts-session")
    assert stored.get("ServerSideEncryption") == "AES256", (
        f"the accepted AES256 write is stored with {stored.get('ServerSideEncryption')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
