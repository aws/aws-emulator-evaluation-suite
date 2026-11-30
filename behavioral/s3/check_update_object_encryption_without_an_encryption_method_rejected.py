"""update-object-encryption-without-an-encryption-method-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-without-an-encryption-method-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_PAYLOAD = b'{"sensor": "north-7", "reading": 21.5}\n'
_MALFORMED = (
    "The XML you provided was not well-formed or did not validate against our published schema"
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


def _undo_unless_gone(undo, *gone_codes: str):
    """Cleanup that runs ``undo()`` and raises on anything but the resource's not-found codes."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _refused(call):
    """``(HTTP status, Error.Code, Error.Message)`` of a refused ``call``; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        meta, error = exc.response["ResponseMetadata"], exc.response["Error"]
        return meta["HTTPStatusCode"], error.get("Code"), error.get("Message")
    raise AssertionError(f"an update naming no encryption method was accepted: {answer!r}")


def _drop_object(s3, bucket: str, key: str) -> None:
    """Remove the object and wait until a head no longer finds it."""
    s3.delete_object(Bucket=bucket, Key=key)
    s3.get_waiter("object_not_exists").wait(
        Bucket=bucket, Key=key, WaiterConfig={"Delay": 1, "MaxAttempts": 30}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateObjectEncryption body whose ObjectEncryption names no method is refused as
    MalformedXML and the object keeps SSE-S3; the same request naming SSE-KMS then applies.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateObjectEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    # The SDK refuses an empty union locally; this client sends it so the service answers.
    unchecked = ctx.client("s3", config=Config(parameter_validation=False))
    kms = ctx.client("kms")

    cmk = kms.create_key(
        Description="sim2real key for an object encryption update",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _undo_unless_gone(
        lambda: _schedule_key_deletion(kms, KeyId=cmk, PendingWindowInDays=7), "NotFoundException"
    ))

    bucket = ctx.unique_name("sim2real-uoe-nomethod-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _undo_unless_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    obj = "telemetry/north-7.json"
    put = s3.put_object(Bucket=bucket, Key=obj, Body=_PAYLOAD)
    _on_cleanup(ctx, _undo_unless_gone(lambda: _drop_object(s3, bucket, obj), "NoSuchKey", "NoSuchBucket"))
    assert put.get("ServerSideEncryption") == "AES256", (
        f"PutObject into a bucket with default settings reported {put.get('ServerSideEncryption')!r}"
    )

    answer = _refused(lambda: unchecked.update_object_encryption(
        Bucket=bucket, Key=obj, ObjectEncryption={}
    ))
    assert answer == (400, "MalformedXML", _MALFORMED), (
        f"an ObjectEncryption element with no method was answered {answer!r}"
    )

    unchanged = s3.head_object(Bucket=bucket, Key=obj)
    assert unchanged.get("ServerSideEncryption") == "AES256", (
        f"after the refusal the object reports {unchanged.get('ServerSideEncryption')!r}, not AES256"
    )
    assert unchanged.get("SSEKMSKeyId") is None, (
        "after the refusal the object names a KMS key it was never given"
    )

    unchecked.update_object_encryption(
        Bucket=bucket, Key=obj, ObjectEncryption={"SSEKMS": {"KMSKeyArn": cmk}}
    )
    fetched = s3.get_object(Bucket=bucket, Key=obj)
    data = fetched["Body"].read()
    assert fetched.get("ServerSideEncryption") == "aws:kms", (
        f"after naming SSE-KMS the object is served with {fetched.get('ServerSideEncryption')!r}"
    )
    assert fetched.get("SSEKMSKeyId") == cmk, (
        "after naming SSE-KMS the object is served under a key other than the one named"
    )
    assert data == _PAYLOAD, f"the object now reads {data!r}, expected {_PAYLOAD!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
