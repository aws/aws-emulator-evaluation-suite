"""complete-multipart-if-none-match-with-an-etag-value-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-if-none-match-with-an-etag-value-rejected"
GROUP = "conditional-writes"
SERVICES = ["s3"]

_ONLY_PART = b"single-part payload for a conditionally completed upload"


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a missing bucket is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn):
    """``(status, code, message, header)`` of the error ``fn`` raises; success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            err.get("Code"),
            err.get("Message"),
            err.get("Header"),
        )
    raise AssertionError(f"expected the completion to be refused, but it succeeded: {result!r}")


def _head_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload's If-None-Match accepts only "*": an ETag value is refused as
    unimplemented, no object appears and the upload stays open, and "*" then completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cmin-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    key = "conditional/assembled.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    part_etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_ONLY_PART
    )["ETag"]
    manifest = {"Parts": [{"PartNumber": 1, "ETag": part_etag}]}

    got = _refusal(
        lambda: s3.complete_multipart_upload(
            Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=manifest,
            IfNoneMatch=part_etag,
        )
    )
    want = (
        501,
        "NotImplemented",
        "A header you provided implies functionality that is not implemented",
        "If-None-Match",
    )
    assert got == want, (
        f"CompleteMultipartUpload with If-None-Match set to an ETag answered {got!r}, "
        f"expected {want!r}"
    )
    assert _head_status(s3, bucket, key) == 404, "the refused completion created the object"
    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    assert [(p["PartNumber"], p["ETag"]) for p in listed] == [(1, part_etag)], (
        f"after the refusal the upload listed parts {listed!r}, expected part 1 still open"
    )

    # The same completion with the supported value succeeds on the still-open upload.
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=manifest, IfNoneMatch="*"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _ONLY_PART, f"the '*' completion stored {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
