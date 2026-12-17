"""delete-bucket-holding-only-an-open-multipart-upload."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bucket-holding-only-an-open-multipart-upload"
GROUP = "bucket-delete"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """('ok', None) when ``fn`` succeeds, else (Code, Message)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "ok", None


def _uploads(s3, bucket: str) -> list:
    """Every open upload id in ``bucket``, across all pages."""
    found = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        found += [u["UploadId"] for u in page.get("Uploads", [])]
    return found


def _new_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mpdel-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A general purpose bucket whose only content is an open multipart upload is deleted, upload
    and all, while a twin holding one written object is refused BucketNotEmpty.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-bucket.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    twin = _new_bucket(ctx, s3)

    key = "staging/large.bin"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload),
        "NoSuchUpload", "NoSuchBucket"))
    s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=1, Body=b"p" * 1024)
    assert _uploads(s3, bucket) == [upload], (
        f"the bucket must hold exactly the one open upload before the delete, got "
        f"{len(_uploads(s3, bucket))} upload(s)"
    )
    listed = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert listed == 0, f"an open upload is not an object; ListObjectsV2 counted {listed!r}"

    s3.put_object(Bucket=twin, Key=key, Body=b"written")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=twin, Key=key), "NoSuchBucket"))
    refused = _outcome(lambda: s3.delete_bucket(Bucket=twin))
    assert refused == ("BucketNotEmpty", "The bucket you tried to delete is not empty"), (
        f"a bucket holding a written object must be refused BucketNotEmpty, got {refused!r}"
    )
    s3.head_bucket(Bucket=twin)

    deleted = _outcome(lambda: s3.delete_bucket(Bucket=bucket))
    assert deleted == ("ok", None), (
        f"a bucket holding only an open multipart upload must be deleted, got {deleted!r}"
    )
    gone = _outcome(lambda: s3.list_multipart_uploads(Bucket=bucket))
    assert gone == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"the deleted bucket's uploads must no longer be listable, got {gone!r}"
    )
    part = _outcome(lambda: s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=2,
                                           Body=b"q" * 1024))
    assert part == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"the upload must be unusable once its bucket is deleted, got {part!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
