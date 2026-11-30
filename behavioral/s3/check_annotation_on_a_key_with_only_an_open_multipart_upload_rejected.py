"""annotation-on-a-key-with-only-an-open-multipart-upload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-on-a-key-with-only-an-open-multipart-upload-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]

KEY_MISSING = ("NoSuchKey", "The specified key does not exist.")
ANNOTATION_MISSING = ("NoSuchAnnotation", "The specified annotation does not exist.")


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
    """An open multipart upload is not an object: annotating its key is refused NoSuchKey and
    writes nothing, and once the upload completes the same annotation attaches to the new object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/annotations-overview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annmpu-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "uploads/scan-0042.tiff"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    body = b"II*\x00" + b"\x5a" * 2048
    etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body
    )["ETag"]

    got = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="scanner", AnnotationPayload=b"bay-3"
    ))
    assert got == KEY_MISSING, f"annotating a key with only an open upload gave {got!r}"
    got = _refusal(lambda: s3.list_object_annotations(Bucket=bucket, Key=key))
    assert got == KEY_MISSING, f"listing annotations of a key with only an open upload gave {got!r}"
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    assert [(p["PartNumber"], p["ETag"]) for p in parts] == [(1, etag)], (
        f"the open upload's parts changed after the refused annotation: {parts!r}"
    )

    # Positive control: the completed object takes the identical annotation.
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    names = [a["AnnotationName"] for a in
             s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])]
    assert names == [], f"the completed object starts with annotations {names!r}"
    got = _refusal(
        lambda: s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="scanner")
    )
    assert got == ANNOTATION_MISSING, f"the refused annotation reads back on completion as {got!r}"

    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="scanner", AnnotationPayload=b"bay-3"
    )
    read = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName="scanner")
    assert read["AnnotationPayload"].read() == b"bay-3", (
        "the annotation on the completed object did not read back as 'bay-3'"
    )
    obj = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert obj == body, f"the completed object holds {len(obj)} bytes, expected {len(body)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
