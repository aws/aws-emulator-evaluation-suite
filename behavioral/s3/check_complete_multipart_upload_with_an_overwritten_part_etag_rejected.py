"""complete-multipart-upload-with-an-overwritten-part-etag-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-with-an-overwritten-part-etag-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

PART_BYTES = 5 * 1024 * 1024


def _tolerating(undo, *codes):
    """Cleanup calling ``undo``; anything but the listed not-found codes raises."""
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return runner


def _remove_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _owned_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-mpstale-")
    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_tolerating(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _code_and_message(fn):
    """The ``(code, message)`` ``fn`` is refused with; an unexpected success raises."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a part number is uploaded again, the ETag of its replaced bytes no longer completes the
    upload: InvalidPart, no object, the upload stays open, and the current ETag then completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = _owned_bucket(ctx, s3)
    key = "staged/report.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_tolerating(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    earlier = b"\x5a" * PART_BYTES
    current = b"\x33" * PART_BYTES
    closing = b"closing part\n" * 9

    stale_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                               Body=earlier)["ETag"]
    fresh_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                               Body=current)["ETag"]
    closing_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2,
                                 Body=closing)["ETag"]
    assert stale_tag != fresh_tag, f"both uploads of part 1 returned ETag {stale_tag!r}"

    got = _code_and_message(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": stale_tag},
                                   {"PartNumber": 2, "ETag": closing_tag}]},
    ))
    assert got == ("InvalidPart", "One or more of the specified parts could not be found.  The "
                   "part may not have been uploaded, or the specified entity tag may not match "
                   "the part's entity tag."), f"completing with the replaced ETag gave {got!r}"

    listed = s3.list_objects_v2(Bucket=bucket, Prefix=key).get("Contents", [])
    assert not listed, f"the refused completion left {len(listed)} object(s) under the key"
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    still = [(p["PartNumber"], p["ETag"]) for p in parts]
    assert still == [(1, fresh_tag), (2, closing_tag)], (
        f"after the refusal ListParts shows {still!r}, expected the current parts"
    )

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": fresh_tag},
                                   {"PartNumber": 2, "ETag": closing_tag}]},
    )
    joined = hashlib.md5(
        hashlib.md5(current).digest() + hashlib.md5(closing).digest()
    ).hexdigest()
    assert done["ETag"] == f'"{joined}-2"', f"completion ETag {done['ETag']!r}"
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == current + closing, (
        f"the object is {len(data)} bytes and differs from the current part 1 plus part 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
