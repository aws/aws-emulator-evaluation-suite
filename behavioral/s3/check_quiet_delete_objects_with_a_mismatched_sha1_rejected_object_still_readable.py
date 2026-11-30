"""quiet-delete-objects-with-a-mismatched-sha1-rejected-object-still-readable."""

from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quiet-delete-objects-with-a-mismatched-sha1-rejected-object-still-readable"
GROUP = "request-checksum"
SERVICES = ["s3"]

_KEY = "reports/2020/q1.csv"
_PAYLOAD = b"region,units\nnorth,12\nsouth,7\n"


def _sha1_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode()


def _quiet_delete(s3, bucket: str, mangle) -> dict:
    """Quiet DeleteObjects of the one key; x-amz-checksum-sha1 is ``mangle(serialized body)``."""

    def put_digest(params, **_kwargs):
        params["headers"]["x-amz-checksum-sha1"] = mangle(params["body"])

    hook = "before-call.s3.DeleteObjects"
    s3.meta.events.register(hook, put_digest, unique_id=CHECK)
    try:
        return s3.delete_objects(
            Bucket=bucket,
            ChecksumAlgorithm="SHA1",
            Delete={"Objects": [{"Key": _KEY}], "Quiet": True},
        )
    finally:
        s3.meta.events.unregister(hook, unique_id=CHECK)


def _refused(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; returning normally fails."""
    try:
        out = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object of ``bucket`` and then the bucket; only NoSuchBucket means done."""
    try:
        keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                for o in p.get("Contents", [])]
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A quiet DeleteObjects whose x-amz-checksum-sha1 is a well-formed SHA-1 of other bytes is
    refused with BadDigest and the object stays readable; with its own SHA-1 the key is removed.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-qdel-sha1-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_PAYLOAD)

    code, message, status = _refused(
        lambda: _quiet_delete(s3, bucket, lambda body: _sha1_b64(body[:-1]))
    )
    assert (code, message) == (
        "BadDigest", "The SHA1 you specified did not match the calculated checksum."
    ), f"a SHA-1 of the body minus its last byte gave {(code, message)!r}"
    assert status == 400, f"BadDigest came back with HTTP {status!r}, expected 400"

    survivor = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert survivor == _PAYLOAD, f"after the refusal the object reads {survivor!r}, want {_PAYLOAD!r}"

    accepted = _quiet_delete(s3, bucket, _sha1_b64)
    # Quiet mode reports only failures, so a clean delete names no key at all.
    assert accepted.get("Deleted", []) == [], f"quiet mode still listed {accepted['Deleted']!r}"
    assert accepted.get("Errors", []) == [], f"the matching SHA-1 reported errors {accepted['Errors']!r}"

    code, message, status = _refused(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert (code, message) == ("NoSuchKey", "The specified key does not exist."), (
        f"GetObject after the accepted quiet delete gave {(code, message)!r}"
    )
    assert status == 404, f"NoSuchKey came back with HTTP {status!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
