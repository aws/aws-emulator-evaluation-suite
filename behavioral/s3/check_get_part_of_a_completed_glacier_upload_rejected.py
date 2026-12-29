"""get-part-of-a-completed-glacier-upload-rejected."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-of-a-completed-glacier-upload-rejected"
GROUP = "get-part"
SERVICES = ["s3"]

_ARCHIVED = (
    "InvalidObjectState",
    "The operation is not valid for the object's storage class",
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


def _refused(call):
    """``(code, message)`` of the refusal ``call`` meets; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _one_part_upload(ctx, s3, bucket: str, key: str, body: bytes, storage_class: str):
    """Open an upload of ``key`` in ``storage_class`` holding ``body`` as part 1."""
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, StorageClass=storage_class)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=u),
        "NoSuchUpload"))
    # The upload id is an opaque token sent back in the query string: non-empty, no whitespace.
    assert isinstance(upload_id, str) and re.fullmatch(r"\S+", upload_id), (
        f"CreateMultipartUpload returned an upload id that is not a token: {upload_id!r}")
    etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body)["ETag"]
    # A part stored with SSE-S3 carries the quoted hex MD5 of its bytes as its ETag.
    assert etag == f'"{hashlib.md5(body).hexdigest()}"', (
        f"UploadPart returned ETag {etag!r}, not the quoted MD5 of the part's bytes")
    return upload_id, etag


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart serves a GLACIER upload's part while the upload is open, and answers
    InvalidObjectState once it completes into an archived object; a STANDARD twin still serves.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gparch-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    cold_key, warm_key = "ledger/archived-batch.bin", "ledger/standard-batch.bin"
    cold_body, warm_body = b"cold ledger rows " * 8, b"warm ledger rows " * 8
    for key in (cold_key, warm_key):
        ctx.on_cleanup(_teardown(
            lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))

    cold_id, cold_etag = _one_part_upload(ctx, s3, bucket, cold_key, cold_body, "GLACIER")
    warm_id, warm_etag = _one_part_upload(ctx, s3, bucket, warm_key, warm_body, "STANDARD")
    assert cold_id != warm_id, "two open uploads were given the same upload id"

    open_read = s3.get_part(Bucket=bucket, Key=cold_key, UploadId=cold_id, PartNumber=1)
    open_bytes = open_read["Body"].read()
    assert open_bytes == cold_body, f"the open GLACIER upload's part read back {open_bytes!r}"
    assert open_read.get("StorageClass") == "GLACIER", (
        f"the open upload's part reported storage class {open_read.get('StorageClass')!r}")

    for key, upload_id, etag in ((cold_key, cold_id, cold_etag), (warm_key, warm_id, warm_etag)):
        s3.complete_multipart_upload(
            Bucket=bucket, Key=key, UploadId=upload_id,
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})

    stored_class = s3.head_object(Bucket=bucket, Key=cold_key).get("StorageClass")
    assert stored_class == "GLACIER", f"the completed object is stored as {stored_class!r}"

    got = _refused(lambda: s3.get_part(
        Bucket=bucket, Key=cold_key, UploadId=cold_id, PartNumber=1))
    assert got == _ARCHIVED, (
        f"GetPart of the completed GLACIER upload answered {got!r}, expected {_ARCHIVED!r}")

    warm_read = s3.get_part(Bucket=bucket, Key=warm_key, UploadId=warm_id, PartNumber=1)
    warm_bytes = warm_read["Body"].read()
    assert warm_bytes == warm_body, f"the completed STANDARD twin's part read back {warm_bytes!r}"
    status = warm_read.get("MultipartUploadStatus")
    assert status == "COMPLETED", f"the STANDARD twin's part reported upload status {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
