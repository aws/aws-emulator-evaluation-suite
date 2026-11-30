"""complete-multipart-upload-location-names-the-assembled-object."""
from __future__ import annotations

import re
from urllib.parse import quote_plus

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-location-names-the-assembled-object"
GROUP = "multipart-upload"
SERVICES = ["s3"]

_PART_ONE = b"a" * (5 * 1024 * 1024)
_PART_TWO = b"tail of the assembled object"
_KEY = "archive/two parts/assembled.bin"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused, but returned {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CompleteMultipartUpload returns a Location URL naming the bucket and the form-encoded key of
    the object it assembled, which then reads back at that key with both parts' bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpuloc-")
    config = {}
    if ctx.region != "us-east-1":
        config["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    parts = []
    for number, body in ((1, _PART_ONE), (2, _PART_TWO)):
        etag = s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=body
        )["ETag"]
        parts.append({"PartNumber": number, "ETag": etag})
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )

    assert done.get("Bucket") == bucket, f"CompleteMultipartUpload named bucket {done.get('Bucket')!r}"
    assert done.get("Key") == _KEY, f"CompleteMultipartUpload named key {done.get('Key')!r}"
    location = done.get("Location")
    assert isinstance(location, str), f"CompleteMultipartUpload returned no Location: {done!r}"
    problem = ctx.published_url_mismatch(
        location, labels=(bucket,), path=re.escape("/" + quote_plus(_KEY))
    )
    assert problem is None, f"Location {location!r} does not name the object: {problem}"

    head = s3.head_object(Bucket=bucket, Key=_KEY)
    size = len(_PART_ONE) + len(_PART_TWO)
    assert head["ContentLength"] == size, f"assembled object is {head['ContentLength']} bytes, not {size}"
    assert head["ETag"] == done["ETag"], f"HeadObject ETag {head['ETag']!r} != {done['ETag']!r}"
    assert head["ETag"].strip('"').endswith("-2"), f"assembled ETag {head['ETag']!r} lacks '-2'"
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body[: len(_PART_ONE)] == _PART_ONE, "the first part's bytes do not read back as uploaded"
    assert body[len(_PART_ONE) :] == _PART_TWO, f"bytes after part one read {body[len(_PART_ONE):]!r}"

    # The completed upload is consumed: its parts can no longer be listed.
    gone = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id))
    assert gone == (
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, "
        "or the upload may have been aborted or completed.",
    ), f"ListParts on the completed upload answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
