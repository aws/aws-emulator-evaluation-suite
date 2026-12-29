"""get-part-of-an-sse-c-upload-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-of-an-sse-c-upload-rejected"
GROUP = "get-part"
SERVICES = ["s3"]

_SSE_C_REFUSAL = (
    "InvalidRequest",
    "Server-side encryption with customer-provided keys (SSE-C) is not supported for this operation.",
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _upload_token(upload_id, what: str) -> str:
    """Assert an upload id is an opaque token sent back in the query string: non-empty, no
    whitespace."""
    assert isinstance(upload_id, str) and re.fullmatch(r"\S+", upload_id), (
        f"CreateMultipartUpload of the {what} returned an upload id that is not a token: "
        f"{upload_id!r}")
    return upload_id


def _refused(call):
    """``(code, message)`` of the refusal ``call`` meets; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart does not serve a part of an upload encrypted with a customer-provided key, while
    the same request on an SSE-S3 upload in the same bucket returns the part's bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpssec-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # A new general purpose bucket blocks SSE-C writes until its encryption rule unblocks them.
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
    }]})

    # 32 hex characters are the 256-bit key; every SSE-C member takes it as a string.
    secret = secrets.token_hex(16)
    sealed_key, open_key = "vault/sealed-chunk.bin", "vault/open-chunk.bin"
    sealed_body, open_body = b"sealed chunk payload", b"open chunk payload"

    sealed_id = s3.create_multipart_upload(
        Bucket=bucket, Key=sealed_key,
        SSECustomerAlgorithm="AES256", SSECustomerKey=secret)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=sealed_key, UploadId=sealed_id),
        "NoSuchUpload"))
    _upload_token(sealed_id, "SSE-C upload")
    sealed_part = s3.upload_part(
        Bucket=bucket, Key=sealed_key, UploadId=sealed_id, PartNumber=1, Body=sealed_body,
        SSECustomerAlgorithm="AES256", SSECustomerKey=secret)
    assert sealed_part.get("SSECustomerAlgorithm") == "AES256", (
        f"the sealed part was stored with {sealed_part.get('SSECustomerAlgorithm')!r}")

    open_id = s3.create_multipart_upload(Bucket=bucket, Key=open_key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=open_key, UploadId=open_id),
        "NoSuchUpload"))
    _upload_token(open_id, "SSE-S3 upload")
    assert open_id != sealed_id, "two open uploads were given the same upload id"
    s3.upload_part(Bucket=bucket, Key=open_key, UploadId=open_id, PartNumber=1, Body=open_body)

    control = s3.get_part(Bucket=bucket, Key=open_key, UploadId=open_id, PartNumber=1)
    control_bytes = control["Body"].read()
    assert control_bytes == open_body, f"the SSE-S3 upload's part read back {control_bytes!r}"
    assert control.get("ServerSideEncryption") == "AES256", (
        f"the SSE-S3 part reported encryption {control.get('ServerSideEncryption')!r}")

    got = _refused(lambda: s3.get_part(
        Bucket=bucket, Key=sealed_key, UploadId=sealed_id, PartNumber=1))
    assert got == _SSE_C_REFUSAL, (
        f"GetPart of the SSE-C upload answered {got!r}, expected {_SSE_C_REFUSAL!r}")

    listed = s3.list_parts(
        Bucket=bucket, Key=sealed_key, UploadId=sealed_id,
        SSECustomerAlgorithm="AES256", SSECustomerKey=secret)
    sizes = [(p["PartNumber"], p["Size"]) for p in listed.get("Parts", [])]
    assert sizes == [(1, len(sealed_body))], (
        f"after the refused read the sealed upload lists parts {sizes!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
