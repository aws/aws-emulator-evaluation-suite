"""put-bucket-cors-unlisted-checksum-algorithm-hint-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-cors-unlisted-checksum-algorithm-hint-rejected"
GROUP = "checksum-algorithm-hint"
SERVICES = ["s3"]

_ALGORITHM_HEADER = "x-amz-sdk-checksum-algorithm"
_EVENT = "s3.PutBucketCors"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """(status, code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _rule(origin: str, method: str, max_age: int) -> dict:
    return {"AllowedOrigins": [origin], "AllowedMethods": [method], "MaxAgeSeconds": max_age}


def _write(s3, bucket: str, hint: str, rule: dict, sent: list) -> None:
    """PUT the CORS rule with the algorithm header rewritten to ``hint`` after CRC32 is computed."""

    def rewrite(request, **_):
        del request.headers[_ALGORITHM_HEADER]
        request.headers[_ALGORITHM_HEADER] = hint

    def observe(request, **_):
        value = request.headers.get(_ALGORITHM_HEADER)
        crc = request.headers.get("x-amz-checksum-crc32")
        sent.append((value.decode() if isinstance(value, bytes) else value, bool(crc)))

    s3.meta.events.register(f"before-sign.{_EVENT}", rewrite)
    s3.meta.events.register(f"before-send.{_EVENT}", observe)
    try:
        s3.put_bucket_cors(
            Bucket=bucket, CORSConfiguration={"CORSRules": [rule]}, ChecksumAlgorithm="CRC32"
        )
    finally:
        s3.meta.events.unregister(f"before-sign.{_EVENT}", rewrite)
        s3.meta.events.unregister(f"before-send.{_EVENT}", observe)


def _stored_rules(s3, bucket: str) -> list:
    return [
        {k: r[k] for k in ("AllowedOrigins", "AllowedMethods", "MaxAgeSeconds")}
        for r in s3.get_bucket_cors(Bucket=bucket)["CORSRules"]
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PutBucketCors whose checksum algorithm header names no supported algorithm is refused even
    beside a valid CRC32 checksum, and stores nothing; the same request naming CRC32 is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketCors.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3cka-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    absent = (404, "NoSuchCORSConfiguration", "The CORS configuration does not exist")
    got = _refusal(lambda: s3.get_bucket_cors(Bucket=bucket))
    assert got == absent, f"a new bucket's CORS read answered {got!r}"

    rule = _rule("https://example.com", "GET", 300)
    sent: list = []
    got = _refusal(lambda: _write(s3, bucket, "CRC16", rule, sent))
    assert sent == [("CRC16", True)], f"the request went out as (hint, crc32 present) {sent!r}"
    assert got == (400, "InvalidRequest", "Value for x-amz-sdk-checksum-algorithm header is invalid."), (
        f"the unlisted checksum algorithm answered {got!r}"
    )
    got = _refusal(lambda: s3.get_bucket_cors(Bucket=bucket))
    assert got == absent, f"after the refused write the CORS read answered {got!r}"

    sent.clear()
    _write(s3, bucket, "CRC32", rule, sent)
    assert sent == [("CRC32", True)], f"the request went out as (hint, crc32 present) {sent!r}"
    stored = _stored_rules(s3, bucket)
    assert stored == [rule], f"after the CRC32 write the bucket holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
