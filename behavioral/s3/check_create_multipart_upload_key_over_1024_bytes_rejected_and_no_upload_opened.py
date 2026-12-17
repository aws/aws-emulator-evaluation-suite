"""create-multipart-upload-key-over-1024-bytes-rejected-and-no-upload-opened."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multipart-upload-key-over-1024-bytes-rejected-and-no-upload-opened"
GROUP = "limits"
SERVICES = ["s3"]

_KEY_BYTES = 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be rejected; it returned {result!r}")


def _wipe(s3, bucket: str) -> None:
    """Abort every open upload, delete every object, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateMultipartUpload takes a key of exactly 1024 UTF-8 bytes and completes it into a
    readable object; a 1025-byte key is KeyTooLongError and opens no upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpukey-")
    req = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: _wipe(s3, bucket), "NoSuchBucket"))

    # A two-byte character in the key proves the limit is counted in bytes.
    longest = "é" + "k" * (_KEY_BYTES - 2)
    assert len(longest.encode("utf-8")) == _KEY_BYTES, "control key is not 1024 bytes"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=longest)["UploadId"]
    data = b"bytes stored under the longest legal key\n"
    etag = s3.upload_part(Bucket=bucket, Key=longest, UploadId=upload, PartNumber=1,
                          Body=data)["ETag"]
    s3.complete_multipart_upload(Bucket=bucket, Key=longest, UploadId=upload,
                                 MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    read = s3.get_object(Bucket=bucket, Key=longest)["Body"].read()
    assert read == data, f"the 1024-byte key read back {len(read)} bytes, not the uploaded part"

    too_long = "é" + "k" * (_KEY_BYTES - 1)
    assert len(too_long.encode("utf-8")) == _KEY_BYTES + 1, "refused key is not 1025 bytes"
    got = _rejection(lambda: s3.create_multipart_upload(Bucket=bucket, Key=too_long))
    assert got == ("KeyTooLongError", "Your key is too long"), (
        f"a 1025-byte key drew {got!r}, expected KeyTooLongError 'Your key is too long'"
    )

    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket)
    open_keys = [u["Key"] for page in pages for u in page.get("Uploads", [])]
    assert open_keys == [], f"{len(open_keys)} upload(s) remain open after the refusal"
    stored = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
              for o in page.get("Contents", [])]
    assert stored == [longest], (
        f"bucket holds {len(stored)} object(s) with key lengths "
        f"{[len(k.encode('utf-8')) for k in stored]!r}, expected one 1024-byte key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
