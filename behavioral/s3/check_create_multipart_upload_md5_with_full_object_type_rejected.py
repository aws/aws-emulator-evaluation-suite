"""create-multipart-upload-md5-with-full-object-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multipart-upload-md5-with-full-object-type-rejected"
GROUP = "checksums"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, status) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"CreateMultipartUpload was expected to be refused but succeeded: {result!r}")


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-md5full-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _open_uploads(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix)
    return [(u["Key"], u.get("ChecksumAlgorithm"), u.get("ChecksumType"))
            for page in pages for u in page.get("Uploads", [])]


def _start(ctx, s3, bucket: str, key: str, **checksum) -> dict:
    created = s3.create_multipart_upload(Bucket=bucket, Key=key, **checksum)
    upload_id = created["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload"))
    return created


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """MD5 supports only the COMPOSITE checksum type, so a multipart upload asking for MD5 as
    FULL_OBJECT is refused and opens nothing, while MD5 COMPOSITE and CRC32 FULL_OBJECT both open.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    refused_key = "md5-full/object.bin"
    got = _refusal(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key=refused_key, ChecksumAlgorithm="MD5", ChecksumType="FULL_OBJECT"))
    want = ("InvalidRequest", "The FULL_OBJECT checksum type cannot be used with the md5 checksum algorithm.", 400)
    assert got == want, f"CreateMultipartUpload MD5 + FULL_OBJECT answered {got!r}, expected {want!r}"
    assert _open_uploads(s3, bucket, refused_key) == [], (
        f"the refused request left uploads open: {_open_uploads(s3, bucket, refused_key)!r}")

    composite = _start(ctx, s3, bucket, "md5-composite/object.bin",
                       ChecksumAlgorithm="MD5", ChecksumType="COMPOSITE")
    assert (composite.get("ChecksumAlgorithm"), composite.get("ChecksumType")) == ("MD5", "COMPOSITE"), (
        f"MD5 + COMPOSITE opened with {composite.get('ChecksumAlgorithm')!r}/{composite.get('ChecksumType')!r}")

    full = _start(ctx, s3, bucket, "crc32-full/object.bin",
                  ChecksumAlgorithm="CRC32", ChecksumType="FULL_OBJECT")
    assert (full.get("ChecksumAlgorithm"), full.get("ChecksumType")) == ("CRC32", "FULL_OBJECT"), (
        f"CRC32 + FULL_OBJECT opened with {full.get('ChecksumAlgorithm')!r}/{full.get('ChecksumType')!r}")

    opened = sorted(_open_uploads(s3, bucket, ""))
    assert opened == [("crc32-full/object.bin", "CRC32", "FULL_OBJECT"),
                      ("md5-composite/object.bin", "MD5", "COMPOSITE")], (
        f"ListMultipartUploads shows {opened!r}, expected exactly the two accepted uploads")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
