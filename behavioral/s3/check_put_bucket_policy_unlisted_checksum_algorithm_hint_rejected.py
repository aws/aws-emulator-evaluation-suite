"""put-bucket-policy-unlisted-checksum-algorithm-hint-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-policy-unlisted-checksum-algorithm-hint-rejected"
GROUP = "checksum-algorithm-hint"
SERVICES = ["s3"]

_HINT = "x-amz-sdk-checksum-algorithm"
_OP = "s3.PutBucketPolicy"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn) -> tuple[int, str, str]:
    """HTTP status, code and message ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        meta = exc.response["ResponseMetadata"]
        return meta["HTTPStatusCode"], exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected; the call answered {answer!r}")


def _put_policy(s3, bucket: str, document: str, algorithm: str, wire: list) -> None:
    """Send PutBucketPolicy with a CRC32 checksum and the algorithm header set to ``algorithm``."""

    def set_hint(request, **_):
        del request.headers[_HINT]
        request.headers[_HINT] = algorithm

    def note(request, **_):
        hint = request.headers.get(_HINT)
        wire.append(
            (hint.decode() if isinstance(hint, bytes) else hint,
             "x-amz-checksum-crc32" in request.headers)
        )

    s3.meta.events.register(f"before-sign.{_OP}", set_hint)
    s3.meta.events.register(f"before-send.{_OP}", note)
    try:
        s3.put_bucket_policy(Bucket=bucket, Policy=document, ChecksumAlgorithm="CRC32")
    finally:
        s3.meta.events.unregister(f"before-sign.{_OP}", set_hint)
        s3.meta.events.unregister(f"before-send.{_OP}", note)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketPolicy naming an unsupported checksum algorithm is refused beside a valid CRC32
    checksum and leaves the bucket without a policy; naming CRC32, the same policy is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3pka-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    statement = {
        "Sid": "OwnAccountReadsObjects",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }
    document = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    no_policy = (404, "NoSuchBucketPolicy", "The bucket policy does not exist")

    got = _error_of(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert got == no_policy, f"a new bucket's policy read answered {got!r}"

    wire: list = []
    got = _error_of(lambda: _put_policy(s3, bucket, document, "SHA3", wire))
    assert wire == [("SHA3", True)], f"the policy write went out as (hint, crc32 sent) {wire!r}"
    assert got == (400, "InvalidRequest", "Value for x-amz-sdk-checksum-algorithm header is invalid."), (
        f"an unsupported checksum algorithm on PutBucketPolicy answered {got!r}"
    )
    got = _error_of(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert got == no_policy, f"the policy read after the refusal answered {got!r}"

    wire.clear()
    _put_policy(s3, bucket, document, "CRC32", wire)
    assert wire == [("CRC32", True)], f"the policy write went out as (hint, crc32 sent) {wire!r}"
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    assert stored == [statement], f"after the CRC32 write the bucket policy holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
