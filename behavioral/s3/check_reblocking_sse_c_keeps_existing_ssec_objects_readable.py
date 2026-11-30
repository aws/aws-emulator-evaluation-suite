"""reblocking-sse-c-keeps-existing-ssec-objects-readable."""
from __future__ import annotations

import base64
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reblocking-sse-c-keeps-existing-ssec-objects-readable"
GROUP = "default-encryption"
SERVICES = ["s3"]

_CUSTOMER_KEY = hashlib.sha256(b"reblock scenario customer key").digest()
_HELD_BODY = b"written while SSE-C uploads were allowed\n"
_FRESH_BODY = b"written after SSE-C was blocked again\n"

_OPEN_RULE = {
    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
    "BucketKeyEnabled": False,
    "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
}
_CLOSED_RULE = {
    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"},
    "BucketKeyEnabled": True,
    "BlockedEncryptionTypes": {"EncryptionType": ["SSE-C"]},
}


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; a failed delete raises."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
                if out.get("Errors"):
                    raise AssertionError(f"emptying {bucket} left errors {out['Errors']!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-reblock-")
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return bucket


def _rule_until(s3, bucket: str, want: dict) -> dict:
    """Poll GetBucketEncryption until its single rule equals ``want``; raise with the last read."""
    last = None
    for attempt in range(10):
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        last = rules
        if rules == [want]:
            return rules[0]
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"GetBucketEncryption never returned [{want!r}]; last read {last!r}")


def _put_ssec(s3, bucket: str, key: str, body: bytes):
    return s3.put_object(
        Bucket=bucket, Key=key, Body=body,
        SSECustomerAlgorithm="AES256", SSECustomerKey=_CUSTOMER_KEY,
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Each default-encryption rule reads back member by member, and blocking SSE-C again refuses
    new SSE-C uploads while an SSE-C object stored before the block stays readable with its key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/blocking-unblocking-s3-c-encryption-gpb.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key_md5 = base64.b64encode(hashlib.md5(_CUSTOMER_KEY).digest()).decode()

    s3.put_bucket_encryption(
        Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [_OPEN_RULE]}
    )
    _rule_until(s3, bucket, _OPEN_RULE)

    # The unblock is a bucket setting; the first SSE-C upload waits for it to take effect.
    held = None
    for attempt in range(10):
        try:
            held = _put_ssec(s3, bucket, "held.bin", _HELD_BODY)
            break
        except ClientError as exc:
            if _code(exc) != "AccessDenied":
                raise
            time.sleep(min(2 ** attempt, 8))
    assert held is not None, "an SSE-C upload was still refused after SSE-C was unblocked"
    assert held.get("SSECustomerKeyMD5") == key_md5, (
        f"PutObject echoed SSECustomerKeyMD5 {held.get('SSECustomerKeyMD5')!r}, expected {key_md5!r}"
    )

    s3.put_bucket_encryption(
        Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [_CLOSED_RULE]}
    )
    closed = _rule_until(s3, bucket, _CLOSED_RULE)
    assert "KMSMasterKeyID" not in closed["ApplyServerSideEncryptionByDefault"], (
        f"a rule set without a key id read back with one: {closed!r}"
    )

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    expected = ("AccessDenied", (
        f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
        f"\"arn:aws:s3:::{bucket}/late.bin\" because this bucket has blocked upload requests that "
        f"specify Server Side Encryption with Customer provided keys (SSE-C). Please specify a "
        f"different server-side encryption type."
    ))
    # The re-block also takes effect asynchronously: poll until the upload is refused.
    got = None
    for attempt in range(10):
        try:
            _put_ssec(s3, bucket, "late.bin", b"must not be stored\n")
            s3.delete_object(Bucket=bucket, Key="late.bin")
        except ClientError as exc:
            got = (_code(exc), exc.response["Error"].get("Message", ""))
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == expected, f"a new SSE-C upload after the re-block answered {got!r}, not {expected!r}"
    assert _refusal(lambda: s3.head_object(Bucket=bucket, Key="late.bin"))[0] == "404", (
        "the refused SSE-C upload left an object at late.bin"
    )

    read = s3.get_object(
        Bucket=bucket, Key="held.bin",
        SSECustomerAlgorithm="AES256", SSECustomerKey=_CUSTOMER_KEY,
    )
    body = read["Body"].read()
    assert body == _HELD_BODY, f"the pre-existing SSE-C object read back {body!r}"
    assert (read.get("SSECustomerAlgorithm"), read.get("SSECustomerKeyMD5")) == ("AES256", key_md5), (
        f"GetObject reported SSE-C as {(read.get('SSECustomerAlgorithm'), read.get('SSECustomerKeyMD5'))!r}"
    )

    s3.put_object(Bucket=bucket, Key="fresh.txt", Body=_FRESH_BODY)
    head = s3.head_object(Bucket=bucket, Key="fresh.txt")
    assert (head.get("ServerSideEncryption"), head.get("BucketKeyEnabled")) == ("aws:kms", True), (
        "an upload with no encryption headers must take the new aws:kms default with a bucket key; "
        f"got {(head.get('ServerSideEncryption'), head.get('BucketKeyEnabled'))!r}"
    )

    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    keys = sorted(o["Key"] for page in pages for o in page.get("Contents", []))
    assert keys == ["fresh.txt", "held.bin"], f"the bucket lists {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
