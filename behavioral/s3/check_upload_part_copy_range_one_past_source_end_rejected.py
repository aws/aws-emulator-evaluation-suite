"""upload-part-copy-range-one-past-source-end-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-range-one-past-source-end-rejected"
GROUP = "multipart-copy"
SERVICES = ["s3"]

_SOURCE_SIZE = 6 * 1024 * 1024
_SOURCE = bytes((i * 31 + 7) % 251 for i in range(_SOURCE_SIZE))


def _refusal(call):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return runner


def _empty_and_drop_bucket(s3, bucket):
    """Abort open uploads, delete every object version, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            _ignore_gone(lambda u=up: s3.abort_multipart_upload(
                Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")()
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """UploadPartCopy refuses a CopySourceRange whose last byte is one past the source's end and
    stores no part; the range ending on the final byte copies those exact bytes into the object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3-upcr-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_ignore_gone(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="source.bin", Body=_SOURCE)
    upload = s3.create_multipart_upload(Bucket=bucket, Key="assembled.bin")["UploadId"]
    ctx.on_cleanup(_ignore_gone(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key="assembled.bin", UploadId=upload),
        "NoSuchUpload"))
    source = {"Bucket": bucket, "Key": "source.bin"}

    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key="assembled.bin", UploadId=upload, PartNumber=1,
        CopySource=source, CopySourceRange=f"bytes=0-{_SOURCE_SIZE}"))
    expected = ("InvalidArgument",
                f"Range specified is not valid for source object of size: {_SOURCE_SIZE}")
    assert got == expected, f"a range one byte past the source end gave {got!r}, expected {expected!r}"

    parts = s3.list_parts(Bucket=bucket, Key="assembled.bin", UploadId=upload).get("Parts", [])
    assert parts == [], f"the refused copy left parts behind: {parts!r}"

    copied = s3.upload_part_copy(
        Bucket=bucket, Key="assembled.bin", UploadId=upload, PartNumber=1,
        CopySource=source, CopySourceRange=f"bytes=0-{_SOURCE_SIZE - 1}")
    etag = copied["CopyPartResult"]["ETag"]
    want_etag = f'"{hashlib.md5(_SOURCE).hexdigest()}"'
    assert etag == want_etag, f"the copied part's ETag is {etag!r}, expected the MD5 {want_etag!r}"

    listed = s3.list_parts(Bucket=bucket, Key="assembled.bin", UploadId=upload)["Parts"]
    sizes = [(p["PartNumber"], p["Size"]) for p in listed]
    assert sizes == [(1, _SOURCE_SIZE)], f"ListParts reported {sizes!r}, expected [(1, {_SOURCE_SIZE})]"

    s3.complete_multipart_upload(
        Bucket=bucket, Key="assembled.bin", UploadId=upload,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    body = s3.get_object(Bucket=bucket, Key="assembled.bin")["Body"].read()
    assert len(body) == _SOURCE_SIZE and body == _SOURCE, (
        f"the assembled object holds {len(body)} bytes that differ from the source's {_SOURCE_SIZE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
