"""complete-multipart-rejected-for-unknown-part-keeps-the-existing-object."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-rejected-for-unknown-part-keeps-the-existing-object"
GROUP = "multipart"
SERVICES = ["s3"]

INVALID_PART = (
    "InvalidPart",
    "One or more of the specified parts could not be found.  The part may not have been "
    "uploaded, or the specified entity tag may not match the part's entity tag.",
)
PART_SIZE = 5 * 1024 * 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CompleteMultipartUpload naming a part ETag never uploaded is refused InvalidPart: the
    object already at the key keeps its bytes, the upload and its parts stay open, and the
    corrected request then replaces the object with the assembled parts.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpukeep-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "exports/archive.bin"
    original = b"nightly export, generation 1\n"
    put = s3.put_object(Bucket=bucket, Key=key, Body=original)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    first = b"\x11" * PART_SIZE
    second = b"\x22" * 4096
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    etag1 = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=first
    )["ETag"]
    etag2 = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, Body=second
    )["ETag"]
    # The MD5 of bytes that were never uploaded as part 2.
    stranger = '"' + hashlib.md5(b"\x33" * 4096).hexdigest() + '"'
    assert stranger != etag2, "the substitute ETag collided with the uploaded part's ETag"

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": etag1}, {"PartNumber": 2, "ETag": stranger},
        ]},
    ))
    assert got == INVALID_PART, f"completing with an unknown part ETag gave {got!r}"

    current = s3.get_object(Bucket=bucket, Key=key)
    body = current["Body"].read()
    assert body == original, (
        f"after the refused completion the key holds {len(body)} bytes, not the "
        f"{len(original)}-byte object written before it"
    )
    assert current["ETag"] == put["ETag"], "the refused completion changed the object's ETag"

    uploads = s3.list_multipart_uploads(Bucket=bucket, Prefix=key).get("Uploads", [])
    assert upload_id in [u["UploadId"] for u in uploads], (
        f"the refused completion closed the upload; {len(uploads)} upload(s) remain listed"
    )
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    seen = [(p["PartNumber"], p["ETag"], p["Size"]) for p in parts]
    assert seen == [(1, etag1, PART_SIZE), (2, etag2, len(second))], (
        f"the open upload's parts after the refusal were {seen!r}"
    )

    # Positive control: the same upload completes once the uploaded ETag is named.
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": etag1}, {"PartNumber": 2, "ETag": etag2},
        ]},
    )
    assembled = s3.get_object(Bucket=bucket, Key=key)
    data = assembled["Body"].read()
    assert data == first + second, (
        f"the assembled object holds {len(data)} bytes, expected {len(first) + len(second)} "
        "in part order"
    )
    assert assembled["ETag"] == done["ETag"] != put["ETag"], (
        "the object read after completion does not carry the completion's new ETag"
    )
    after = s3.list_multipart_uploads(Bucket=bucket, Prefix=key).get("Uploads", [])
    assert upload_id not in [u["UploadId"] for u in after], "the completed upload is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
