"""upload-part-under-a-disabled-sse-kms-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-under-a-disabled-sse-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "s3"]

_BUDGET_S = 60.0


def _await_terminal_refusal(fn, code: str, message: str, budget_s: float = _BUDGET_S,
                             interval_s: float = 3.0) -> None:
    """Retry fn() until it raises exactly (code, message); S3 may still serve a call off a
    cached data key right after the key is disabled, so a bare success is not yet the terminal
    state. ``fn`` must be safe to call more than once."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            assert err.get("Code") == code, f"expected code {code!r}, got {err!r}"
            assert err.get("Message", "") == message, (
                f"expected message {message!r}, got {err.get('Message', '')!r}"
            )
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the call kept succeeding ({result!r}) for {budget_s:.0f}s after the key was disabled"
            )
        time.sleep(interval_s)


def expect_error(fn, code: str, message: str):
    """Call fn() once; assert it raises exactly (code, message)."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        assert err.get("Code") == code, f"expected code {code!r}, got {err.get('Code')!r}"
        assert err.get("Message", "") == message, (
            f"expected message {message!r}, got {err.get('Message', '')!r}"
        )
        return
    raise AssertionError(f"expected {code}, but the call SUCCEEDED and returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multipart upload encrypted with SSE-KMS keeps accepting parts off a cached data key for
    a short window after its key is disabled, then UploadPart is refused and only the parts
    uploaded before that point remain on the upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    key = kms.create_key(Description=ctx.unique_name("sim2real-behav-mpukms-"))["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7))
    bucket = ctx.unique_name("sim2real-behav-mpukms-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket))

    upload = s3.create_multipart_upload(Bucket=bucket, Key="large.bin",
                                        ServerSideEncryption="aws:kms", SSEKMSKeyId=key["Arn"])
    upload_id = upload["UploadId"]
    ctx.on_cleanup(lambda: s3.abort_multipart_upload(Bucket=bucket, Key="large.bin", UploadId=upload_id))
    assert upload.get("SSEKMSKeyId") == key["Arn"], f"CreateMultipartUpload answered {upload!r}"
    first = s3.upload_part(Bucket=bucket, Key="large.bin", UploadId=upload_id, PartNumber=1,
                           Body=b"a" * 1024)
    assert first.get("SSEKMSKeyId") == key["Arn"], f"UploadPart 1 answered {first!r}"

    kms.disable_key(KeyId=key["KeyId"])
    _DISABLED = ("KMS.DisabledException", f"{key['Arn']} is disabled.")
    # A probe part number absorbs the cache window; the real next part is attempted only once
    # the key is confirmed terminally disabled, so that single attempt needs no retry.
    _await_terminal_refusal(
        lambda: s3.upload_part(Bucket=bucket, Key="large.bin", UploadId=upload_id, PartNumber=99,
                               Body=b"p" * 1024),
        *_DISABLED,
    )
    expect_error(
        lambda: s3.upload_part(Bucket=bucket, Key="large.bin", UploadId=upload_id, PartNumber=2,
                               Body=b"b" * 1024),
        *_DISABLED,
    )

    parts = [p["PartNumber"] for p in s3.list_parts(
        Bucket=bucket, Key="large.bin", UploadId=upload_id)["Parts"]]
    assert 1 in parts, f"the upload holds parts {parts!r}; part 1 was uploaded before the key was disabled"
    assert 2 not in parts, f"the upload holds parts {parts!r}; the refused part 2 must not land"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
