"""deep-archive-restore-with-a-mismatched-sha512-rejected-and-the-matching-digest-accepted."""

from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-archive-restore-with-a-mismatched-sha512-rejected-and-the-matching-digest-accepted"
GROUP = "request-checksum"
SERVICES = ["s3"]

_OBJECT = "vault/deep-copy.dat"


def _sha512_b64(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha512(blob).digest()).decode()


def _ask_restore(s3, bucket: str, sign_body):
    """Standard-tier, 2-day RestoreObject whose x-amz-checksum-sha512 is ``sign_body(body)``."""

    def attach(params, **_kwargs):
        params["headers"]["x-amz-checksum-sha512"] = sign_body(params["body"])

    name = "before-call.s3.RestoreObject"
    s3.meta.events.register(name, attach, unique_id=CHECK)
    try:
        return s3.restore_object(
            Bucket=bucket, Key=_OBJECT, ChecksumAlgorithm="SHA512",
            RestoreRequest={"Days": 2, "GlacierJobParameters": {"Tier": "Standard"}},
        )
    finally:
        s3.meta.events.unregister(name, unique_id=CHECK)


def _denial(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


def _tear_down(s3, bucket: str) -> None:
    """Delete the object, then the bucket, accepting only their own not-found codes."""
    try:
        s3.delete_object(Bucket=bucket, Key=_OBJECT)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchKey", "NoSuchBucket"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject on a DEEP_ARCHIVE object with a SHA-512 not of its body is refused with
    BadDigest and starts nothing; the matching SHA-512 is accepted and the object keeps its class.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-at-rest.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-da-sha512-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _tear_down(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=b"deep archive payload\n" * 16,
                  StorageClass="DEEP_ARCHIVE")

    # A SHA-512 of the body with its XML whitespace stripped: right length, wrong bytes.
    code, message, status = _denial(
        lambda: _ask_restore(s3, bucket, lambda body: _sha512_b64(body.replace(b" ", b"")))
    )
    assert (code, message) == (
        "BadDigest", "The SHA512 you specified did not match the calculated checksum."
    ), f"a SHA-512 over other bytes gave {(code, message)!r}"
    assert status == 400, f"BadDigest came back with HTTP {status!r}, expected 400"
    head = s3.head_object(Bucket=bucket, Key=_OBJECT)
    assert head.get("StorageClass") == "DEEP_ARCHIVE", f"storage class is {head.get('StorageClass')!r}"
    assert "Restore" not in head, f"the refused restore left Restore={head['Restore']!r} on the object"

    first = _ask_restore(s3, bucket, _sha512_b64)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the matching SHA-512 restore returned HTTP {first['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    end = time.monotonic() + 60
    while True:
        after = s3.head_object(Bucket=bucket, Key=_OBJECT)
        if "Restore" in after or time.monotonic() > end:
            break
        time.sleep(2)
    # The marker reads ongoing-request="true" while running and "false" with an expiry once done.
    assert after.get("Restore", "").startswith('ongoing-request="'), (
        f"HeadObject shows Restore={after.get('Restore')!r} after the accepted restore"
    )
    assert after.get("StorageClass") == "DEEP_ARCHIVE", (
        f"a restore makes a temporary copy; the object itself reports {after.get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
