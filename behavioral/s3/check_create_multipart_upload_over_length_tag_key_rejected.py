"""create-multipart-upload-over-length-tag-key-rejected."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-multipart-upload-over-length-tag-key-rejected'
GROUP = 'object-tagging'
SERVICES = ['s3']

_KEY_INVALID = ("InvalidTag", "The TagKey you have provided is invalid", 400)
_KEY_LIMIT = 128


def _refused_with(fn):
    """(code, message, status) that ``fn`` is refused with; an accepted call raises AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request should have been refused but returned {reply!r}")


def _open_uploads(s3, bucket: str, key: str) -> list:
    """Upload ids still in progress for ``key``, read across every page."""
    ids = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key):
        ids += [u["UploadId"] for u in page.get("Uploads", []) if u["Key"] == key]
    return ids


def _abort_quietly_gone(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort one upload; NoSuchUpload means it was already completed or aborted."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


def _clear_bucket(s3, bucket: str) -> None:
    """Abort leftover uploads, delete every object, then the bucket; NoSuchBucket means done."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for u in page.get("Uploads", []):
                _abort_quietly_gone(s3, bucket, u["Key"], u["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateMultipartUpload whose x-amz-tagging carries a 129-character key is refused InvalidTag
    and opens no upload; a 128-character key opens one whose completed object carries that tag.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-tagkey-")
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))

    key = "exports/batch-0001.dat"
    too_long = urlencode({"t" * (_KEY_LIMIT + 1): "on"})
    got = _refused_with(lambda: s3.create_multipart_upload(Bucket=bucket, Key=key, Tagging=too_long))
    assert got == _KEY_INVALID, f"a {_KEY_LIMIT + 1}-character tag key gave {got!r}, expected {_KEY_INVALID!r}"
    assert _open_uploads(s3, bucket, key) == [], "the refused request left an upload in progress"

    at_limit = "t" * _KEY_LIMIT
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, Tagging=urlencode({at_limit: "on"}))["UploadId"]
    ctx.on_cleanup(lambda: _abort_quietly_gone(s3, bucket, key, upload_id))
    assert _open_uploads(s3, bucket, key) == [upload_id], (
        f"the accepted upload is not the one in progress: {_open_uploads(s3, bucket, key)!r}")

    content = b"row-1\nrow-2\n"
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=content)["ETag"]
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                 MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})

    tag_set = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert tag_set == [{"Key": at_limit, "Value": "on"}], (
        f"the completed object's tag set is {tag_set!r}, expected one {_KEY_LIMIT}-character key")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == content, f"the completed object's bytes are {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
