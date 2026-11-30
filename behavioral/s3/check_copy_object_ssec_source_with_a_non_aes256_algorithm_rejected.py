"""copy-object-ssec-source-with-a-non-aes256-algorithm-rejected."""
from __future__ import annotations

import hashlib
import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-ssec-source-with-a-non-aes256-algorithm-rejected"
GROUP = "sse-c"
SERVICES = ["s3"]

_PAYLOAD = b"quarterly ledger, customer-key encrypted\n" * 64


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject from an SSE-C source refuses a copy-source customer algorithm other than AES256
    and writes no destination; the same copy naming AES256 decrypts the source and succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerSideEncryptionCustomerKeys.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ssecalg-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    # Allow customer-provided keys on this bucket: block only unencrypted writes.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    customer_key = os.urandom(32)
    src, dst = "in/ledger.bin", "out/ledger.bin"
    s3.put_object(Bucket=bucket, Key=src, Body=_PAYLOAD,
                  SSECustomerAlgorithm="AES256", SSECustomerKey=customer_key)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=src), "NoSuchKey"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=dst), "NoSuchKey"))

    source = {"Bucket": bucket, "Key": src}
    got = _refusal(lambda: s3.copy_object(
        Bucket=bucket, Key=dst, CopySource=source,
        CopySourceSSECustomerAlgorithm="AES128", CopySourceSSECustomerKey=customer_key))
    assert got == ("InvalidEncryptionAlgorithmError",
                   "The Encryption request you specified is not valid. Supported value: AES256."), (
        f"a copy-source customer algorithm of AES128 was answered {got!r}"
    )

    leftover = _refusal(lambda: s3.head_object(Bucket=bucket, Key=dst))
    assert leftover[0] == "404", f"the refused copy left a destination object: {leftover!r}"

    done = s3.copy_object(
        Bucket=bucket, Key=dst, CopySource=source,
        CopySourceSSECustomerAlgorithm="AES256", CopySourceSSECustomerKey=customer_key)
    assert done["ServerSideEncryption"] == "AES256", (
        f"the copy into a default SSE-S3 bucket reported {done.get('ServerSideEncryption')!r}"
    )

    copied = s3.get_object(Bucket=bucket, Key=dst)
    body = copied["Body"].read()
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(_PAYLOAD).hexdigest(), (
        f"the copy holds {len(body)} bytes that differ from the {len(_PAYLOAD)}-byte source"
    )
    assert "SSECustomerAlgorithm" not in copied, (
        f"the destination, written without a customer key, still reports SSE-C "
        f"{copied.get('SSECustomerAlgorithm')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
