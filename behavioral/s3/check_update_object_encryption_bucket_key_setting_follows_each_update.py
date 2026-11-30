"""update-object-encryption-bucket-key-setting-follows-each-update."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-bucket-key-setting-follows-each-update"
GROUP = "object-encryption"
SERVICES = ["s3"]

_DOC = b"<invoice id='7781'><total>88.10</total></invoice>\n"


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
    """Cleanup that runs ``undo()``; a failure other than the not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove(s3, bucket: str, key: str) -> None:
    """Delete ``key`` and wait until it is gone."""
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 30}
    )


def _state(resp) -> tuple:
    return resp.get("ServerSideEncryption"), resp.get("BucketKeyEnabled", False)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption's BucketKeyEnabled is what a later read of the object reports: true
    after an update that sets it, false after one that omits it, with the bytes unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_SSEKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real bucket key update target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda: _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-uoe-bkey-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    _on_cleanup(ctx, _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "billing/invoice-7781.xml"
    s3.put_object(Bucket=bucket, Key=key, Body=_DOC)
    _on_cleanup(ctx, _teardown(lambda: _remove(s3, bucket, key), "NoSuchKey", "NoSuchBucket"))
    start = _state(s3.head_object(Bucket=bucket, Key=key))
    assert start == ("AES256", False), f"a fresh object reported (encryption, bucket key) {start!r}"

    s3.update_object_encryption(
        Bucket=bucket, Key=key,
        ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn, "BucketKeyEnabled": True}},
    )
    with_key = s3.head_object(Bucket=bucket, Key=key)
    assert _state(with_key) == ("aws:kms", True), (
        f"after an update setting BucketKeyEnabled the object reports {_state(with_key)!r}"
    )
    assert with_key.get("SSEKMSKeyId") == key_arn, "the object does not name the updated key"

    s3.update_object_encryption(
        Bucket=bucket, Key=key, ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}}
    )
    fetched = s3.get_object(Bucket=bucket, Key=key)
    assert _state(fetched) == ("aws:kms", False), (
        f"after an update omitting BucketKeyEnabled the object is served with {_state(fetched)!r}"
    )
    body = fetched["Body"].read()
    assert body == _DOC, f"the object reads {body!r} after two encryption updates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
