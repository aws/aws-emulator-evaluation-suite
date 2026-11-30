"""put-object-sha512-algorithm-header-without-a-checksum-rejected."""
from __future__ import annotations

import base64
import hashlib
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sha512-algorithm-header-without-a-checksum-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_HOOK_ID = "sim2real-sha512-strip"


def _sha512_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _announce_without_value(request, **_):
    """Keep x-amz-sdk-checksum-algorithm SHA512 on the request but drop the SHA-512 it names."""
    assert request.headers.get("x-amz-checksum-sha512"), (
        f"the upload carried no x-amz-checksum-sha512 header to drop: {sorted(request.headers)!r}"
    )
    del request.headers["x-amz-checksum-sha512"]
    if "x-amz-sdk-checksum-algorithm" in request.headers:
        del request.headers["x-amz-sdk-checksum-algorithm"]
    request.headers["x-amz-sdk-checksum-algorithm"] = "SHA512"


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket`` and then the bucket; a gone bucket is done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutObject naming SHA512 in x-amz-sdk-checksum-algorithm but sending neither the SHA-512 nor a
    trailer is refused and stores nothing; the same upload with its SHA-512 header is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sha512hdr-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))

    body = b"manifest entry " + os.urandom(24).hex().encode()
    digest = _sha512_b64(body)

    s3.meta.events.register("before-sign.s3.PutObject", _announce_without_value, unique_id=_HOOK_ID)
    try:
        code, message = _refusal(lambda: s3.put_object(
            Bucket=bucket, Key="unannounced.txt", Body=body, ChecksumSHA512=digest
        ))
    finally:
        s3.meta.events.unregister("before-sign.s3.PutObject", unique_id=_HOOK_ID)
    assert code == "InvalidRequest", f"the upload with no SHA-512 value was refused with code {code!r}"
    assert message == (
        "x-amz-sdk-checksum-algorithm specified, but no corresponding x-amz-checksum-* "
        "or x-amz-trailer headers were found."
    ), f"the upload with no SHA-512 value was refused with message {message!r}"
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key="unannounced.txt"))
    assert gone[0] == "404", f"after the refusal HeadObject on the key answered {gone!r}"

    put = s3.put_object(Bucket=bucket, Key="announced.txt", Body=body, ChecksumSHA512=digest)
    assert put.get("ChecksumSHA512") == digest, (
        f"the upload with its SHA-512 echoed ChecksumSHA512={put.get('ChecksumSHA512')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key="announced.txt", ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA512") == digest, (
        f"the stored object reports ChecksumSHA512={head.get('ChecksumSHA512')!r}, expected {digest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
