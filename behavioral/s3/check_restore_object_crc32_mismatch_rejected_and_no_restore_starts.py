"""restore-object-crc32-mismatch-rejected-and-no-restore-starts."""
from __future__ import annotations

import base64
import re
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-crc32-mismatch-rejected-and-no-restore-starts"
GROUP = "checksums"
SERVICES = ["s3"]

_RESTORE_REQUEST = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}
_RESTORE_HEADER = re.compile(r'^ongoing-request="(true|false)"(, expiry-date="[^"]+")?$')


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _swap_crc32(wrong: str):
    """A before-sign hook replacing the CRC32 the SDK computed over the restore body with ``wrong``."""

    def hook(request, **_):
        sent = request.headers.get("x-amz-checksum-crc32")
        assert sent, f"the restore request carried no x-amz-checksum-crc32 header: {dict(request.headers)!r}"
        del request.headers["x-amz-checksum-crc32"]
        request.headers["x-amz-checksum-crc32"] = wrong

    return hook


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a gone bucket is done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject whose x-amz-checksum-crc32 does not match its request body is refused with
    BadDigest and starts no restore; the same request with its true CRC32 is accepted with 202.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstcrc-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "cold/journal.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"archived journal entry", StorageClass="GLACIER")
    before = s3.head_object(Bucket=bucket, Key=key)
    assert before.get("StorageClass") == "GLACIER", (
        f"the archived object reports StorageClass={before.get('StorageClass')!r}"
    )
    assert "Restore" not in before, f"a fresh archived object already reports Restore={before['Restore']!r}"

    wrong = base64.b64encode(zlib.crc32(b"a different body").to_bytes(4, "big")).decode()
    hook = _swap_crc32(wrong)
    s3.meta.events.register("before-sign.s3.RestoreObject", hook, unique_id="sim2real-crc32-swap")
    try:
        code, message = _refusal(lambda: s3.restore_object(
            Bucket=bucket, Key=key, RestoreRequest=_RESTORE_REQUEST, ChecksumAlgorithm="CRC32"
        ))
    finally:
        s3.meta.events.unregister("before-sign.s3.RestoreObject", unique_id="sim2real-crc32-swap")
    assert code == "BadDigest", f"a restore with a mismatched CRC32 was refused with code {code!r}"
    assert message == "The CRC32 you specified did not match the calculated checksum.", (
        f"a restore with a mismatched CRC32 was refused with message {message!r}"
    )
    after_refusal = s3.head_object(Bucket=bucket, Key=key)
    assert "Restore" not in after_refusal, (
        f"the refused restore left Restore={after_refusal['Restore']!r} on the object"
    )

    accepted = s3.restore_object(
        Bucket=bucket, Key=key, RestoreRequest=_RESTORE_REQUEST, ChecksumAlgorithm="CRC32"
    )
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the first restore with its true CRC32 answered HTTP {status!r}, expected 202"
    after_restore = s3.head_object(Bucket=bucket, Key=key)
    restore = after_restore.get("Restore")
    assert restore is not None and _RESTORE_HEADER.match(restore), (
        f"after the accepted restore HeadObject reports Restore={restore!r}"
    )
    assert after_restore.get("StorageClass") == "GLACIER", (
        f"the restoring object reports StorageClass={after_restore.get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
