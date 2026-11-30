"""upload-part-copy-of-an-annotated-object-completes-without-its-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-of-an-annotated-object-completes-without-its-annotations"
GROUP = "annotations"
SERVICES = ["s3"]


def _s3_error(fn):
    """(code, message) of the S3 error ``fn()`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"S3 answered a request it should refuse: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _names(s3, bucket: str, key: str) -> list:
    listed = s3.list_object_annotations(Bucket=bucket, Key=key)
    return sorted(a["AnnotationName"] for a in listed.get("Annotations", []))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A multipart copy built with UploadPartCopy reproduces the source bytes but none of its
    annotations, while a CopyObject of the same source carries them.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-upcann-")
    params = {"Bucket": bucket}
    # CreateBucket refuses a LocationConstraint naming its default Region, us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source = "frames/source.bin"
    body = bytes(range(256)) * 64
    s3.put_object(Bucket=bucket, Key=source, Body=body)
    s3.put_object_annotation(Bucket=bucket, Key=source, AnnotationName="camera",
                             AnnotationPayload=b"north gate")

    # Positive control: a single-request copy carries the annotation.
    whole = "frames/copied.bin"
    s3.copy_object(Bucket=bucket, Key=whole, CopySource={"Bucket": bucket, "Key": source})
    assert _names(s3, bucket, whole) == ["camera"], (
        f"CopyObject carried annotations {_names(s3, bucket, whole)!r}")

    assembled = "frames/assembled.bin"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=assembled)["UploadId"]
    ctx.on_cleanup(lambda u=upload: _abort_if_open(s3, bucket, assembled, u))
    part = s3.upload_part_copy(Bucket=bucket, Key=assembled, UploadId=upload, PartNumber=1,
                               CopySource={"Bucket": bucket, "Key": source})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=assembled, UploadId=upload,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["CopyPartResult"]["ETag"]}]})

    got = s3.get_object(Bucket=bucket, Key=assembled)["Body"].read()
    assert got == body, f"the assembled object holds {len(got)} bytes, not the {len(body)}-byte source"
    assert _names(s3, bucket, assembled) == [], (
        f"the assembled object lists annotations {_names(s3, bucket, assembled)!r}")
    missing = _s3_error(lambda: s3.get_object_annotation(
        Bucket=bucket, Key=assembled, AnnotationName="camera"))
    assert missing == ("NoSuchAnnotation", "The specified annotation does not exist."), (
        f"reading the source's annotation on the assembled object answered {missing!r}")
    assert _names(s3, bucket, source) == ["camera"], (
        f"the source annotations changed to {_names(s3, bucket, source)!r}")


def _abort_if_open(s3, bucket: str, key: str, upload: str) -> None:
    """Abort ``upload`` unless it already completed or is gone."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
