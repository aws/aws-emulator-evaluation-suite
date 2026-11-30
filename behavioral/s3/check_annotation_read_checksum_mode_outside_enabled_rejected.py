"""annotation-read-checksum-mode-outside-enabled-rejected."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-read-checksum-mode-outside-enabled-rejected"
GROUP = "annotation-validation"
SERVICES = ["s3"]

_PAYLOAD = b'{"reviewer": "qa", "verdict": "pass"}'
_PAYLOAD_CRC32 = base64.b64encode(zlib.crc32(_PAYLOAD).to_bytes(4, "big")).decode()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An annotation read accepts only ENABLED as its checksum mode: DISABLED is refused as an
    invalid header value, while ENABLED returns the payload with the CRC32 stored at write time.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3acm-")
    key = "reports/quarterly.csv"
    name = "audit"

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=key, Body=b"region,total\nwest,12\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    written = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=_PAYLOAD,
        ChecksumAlgorithm="CRC32",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: s3.delete_object_annotation(Bucket=bucket, Key=key, AnnotationName=name),
            "NoSuchBucket", "NoSuchKey",
        )
    )
    assert written.get("ChecksumCRC32") == _PAYLOAD_CRC32, (
        f"the annotation write returned CRC32 {written.get('ChecksumCRC32')!r}, "
        f"the payload's CRC32 is {_PAYLOAD_CRC32!r}"
    )

    code, msg = _refusal(
        lambda: s3.get_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="DISABLED"
        )
    )
    assert code == "InvalidRequest", f"checksum mode DISABLED answered {code!r} ({msg!r})"
    assert msg == "Value for x-amz-checksum-mode header is invalid.", (
        f"checksum mode DISABLED answered the message {msg!r}"
    )

    got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED")
    body = got["AnnotationPayload"].read()
    assert body == _PAYLOAD, f"the annotation read back as {body!r}"
    assert got.get("ChecksumCRC32") == _PAYLOAD_CRC32, (
        f"checksum mode ENABLED returned CRC32 {got.get('ChecksumCRC32')!r}, "
        f"the payload's CRC32 is {_PAYLOAD_CRC32!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
