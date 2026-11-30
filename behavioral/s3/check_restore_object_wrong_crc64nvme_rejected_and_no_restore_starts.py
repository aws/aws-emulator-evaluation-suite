"""restore-object-wrong-crc64nvme-rejected-and-no-restore-starts."""

from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-wrong-crc64nvme-rejected-and-no-restore-starts"
GROUP = "request-checksum"
SERVICES = ["s3"]

_KEY = "archive/cold-record.bin"

_CRC64_POLY = 0x9A6C9329AC4BC9B5
_ALL_ONES = (1 << 64) - 1


def _crc64nvme(data: bytes) -> str:
    """CRC-64/NVME of ``data`` bit by bit, base64 of its 8 big-endian bytes."""
    reg = _ALL_ONES
    for octet in data:
        reg ^= octet
        for _ in range(8):
            reg = (reg >> 1) ^ _CRC64_POLY if reg & 1 else reg >> 1
    return base64.b64encode((reg ^ _ALL_ONES).to_bytes(8, "big")).decode()


def _restore(s3, bucket: str, digest_of):
    """RestoreObject (Bulk, 1 day) whose x-amz-checksum-crc64nvme is ``digest_of(body)``."""

    def stamp(params, **_kwargs):
        params["headers"]["x-amz-checksum-crc64nvme"] = digest_of(params["body"])

    event = "before-call.s3.RestoreObject"
    s3.meta.events.register(event, stamp, unique_id=CHECK)
    try:
        return s3.restore_object(
            Bucket=bucket, Key=_KEY, ChecksumAlgorithm="CRC64NVME",
            RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}},
        )
    finally:
        s3.meta.events.unregister(event, unique_id=CHECK)


def _error_of(fn) -> tuple[str, str, int]:
    """The refusal ``fn`` raises as (code, message, status); raises if ``fn`` succeeds."""
    try:
        value = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was accepted, returning {value!r}")


def _remove(s3, bucket: str) -> None:
    """Delete the archived object, then the bucket; a missing key or bucket is already done."""
    for step, missing in ((lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"),
                          (lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (missing, "NoSuchBucket"):
                raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject on a GLACIER object with a CRC64NVME that does not match its request body is
    refused with BadDigest and starts no restore; the matching digest is accepted with 202.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rst-crc64-")
    req = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(lambda: _remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"\x00cold\x01" * 32, StorageClass="GLACIER")

    code, message, status = _error_of(
        lambda: _restore(s3, bucket, lambda body: _crc64nvme(body[1:]))
    )
    assert (code, message) == (
        "BadDigest", "The CRC64NVME you specified did not match the calculated checksum."
    ), f"a CRC64NVME of the body without its first byte gave {(code, message)!r}"
    assert status == 400, f"BadDigest came back with HTTP {status!r}, expected 400"

    before = s3.head_object(Bucket=bucket, Key=_KEY)
    assert before.get("StorageClass") == "GLACIER", f"object class is {before.get('StorageClass')!r}"
    assert "Restore" not in before, (
        f"the refused RestoreObject left a restore marker {before['Restore']!r} on the object"
    )

    accepted = _restore(s3, bucket, _crc64nvme)
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the first restore with a matching CRC64NVME returned HTTP {status!r}, not 202"

    deadline = time.monotonic() + 60
    while True:
        marker = s3.head_object(Bucket=bucket, Key=_KEY).get("Restore")
        if marker is not None or time.monotonic() > deadline:
            break
        time.sleep(2)
    # Running restores read ongoing-request="true"; finished ones "false" plus an expiry date.
    assert (marker or "").startswith('ongoing-request="'), (
        f"HeadObject after the accepted restore reports Restore={marker!r}, expected a restore marker"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
