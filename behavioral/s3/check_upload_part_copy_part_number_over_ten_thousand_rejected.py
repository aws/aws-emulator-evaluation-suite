"""upload-part-copy-part-number-over-ten-thousand-rejected."""

from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-part-number-over-ten-thousand-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_SOURCE_BYTES = b"bytes copied server-side into the last legal part slot of an upload\n"
_RANGE_MESSAGE = "Part number must be an integer between 1 and 10000, inclusive"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _listed_parts(s3, bucket: str, key: str, upload_id: str) -> list[tuple[int, int, str]]:
    """Every part of the upload as (PartNumber, Size, ETag), following the part-number marker."""
    out: list[tuple[int, int, str]] = []
    marker = 0
    while True:
        page = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id, PartNumberMarker=marker)
        out.extend((p["PartNumber"], p["Size"], p["ETag"]) for p in page.get("Parts", []))
        if not page.get("IsTruncated"):
            return out
        marker = page["NextPartNumberMarker"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy refuses part number 10001 and leaves the upload empty, while the same copy
    into part 10000 is stored and assembles into an object holding exactly the source bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pcopy-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source_key = "copy-source/original.txt"
    s3.put_object(Bucket=bucket, Key=source_key, Body=_SOURCE_BYTES)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=source_key),
                             "NoSuchKey"))

    key = "copy-target/assembled.txt"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload"))
    copy_source = {"Bucket": bucket, "Key": source_key}

    refused = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=10001, CopySource=copy_source))
    assert refused == ("InvalidArgument", _RANGE_MESSAGE), (
        f"copying into part 10001 answered {refused!r}, expected InvalidArgument with the "
        f"part-number range message"
    )
    before = _listed_parts(s3, bucket, key, upload_id)
    assert before == [], f"the refused copy left parts on the upload: {before!r}"

    source_md5 = hashlib.md5(_SOURCE_BYTES).hexdigest()
    copied = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=10000, CopySource=copy_source)
    part_etag = copied["CopyPartResult"]["ETag"]
    assert part_etag == f'"{source_md5}"', (
        f"part 10000 copy ETag was {part_etag!r}, expected the source MD5 {source_md5!r}"
    )
    after = _listed_parts(s3, bucket, key, upload_id)
    assert after == [(10000, len(_SOURCE_BYTES), part_etag)], (
        f"after copying into part 10000 the upload lists {after!r}, expected only that part"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 10000, "ETag": part_etag}]})
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    obj = s3.get_object(Bucket=bucket, Key=key)
    body = obj["Body"].read()
    assert body == _SOURCE_BYTES, f"the assembled object holds {body!r}, not the source bytes"
    composite = hashlib.md5(bytes.fromhex(source_md5)).hexdigest()
    assert obj["ETag"] == f'"{composite}-1"', (
        f"assembled ETag {obj['ETag']!r}, expected the one-part composite '\"{composite}-1\"'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
