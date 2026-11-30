"""complete-multipart-upload-with-a-mismatched-mpu-object-size-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-with-a-mismatched-mpu-object-size-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_PART_BYTES = b"frame-000|frame-001|frame-002|frame-003|frame-004|frame-005|frame-006\n" * 4


def _refusal(fn):
    """(Code, Message) of the ClientError fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the completion to be refused, but it was accepted: {result!r}")


def _remove_bucket(s3, bucket):
    """Abort uploads, delete objects and the bucket; any code but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_mpu(s3, bucket, key, upload_id):
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload refuses an MpuObjectSize one byte over the parts' total, creates
    no object and keeps the upload open, so the same completion with the true size then succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mpusz-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "media/frames.log"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort_mpu(s3, bucket, key, u))
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_PART_BYTES)
    manifest = {"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}

    declared = len(_PART_BYTES) + 1
    want = (
        "InvalidRequest",
        f"The provided 'x-amz-mp-object-size' header value {declared} does not match what was"
        f" computed: {len(_PART_BYTES)}",
    )
    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=manifest,
        MpuObjectSize=declared,
    ))
    assert got == want, f"MpuObjectSize one over the parts' total: expected {want!r}, got {got!r}"

    try:
        head = s3.head_object(Bucket=bucket, Key=key)
        raise AssertionError(f"the refused completion left an object behind: {head.get('ContentLength')!r} bytes")
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 404, f"HeadObject after the refused completion answered {status!r}, expected 404"

    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    listed = [(p["PartNumber"], p["Size"]) for p in parts]
    assert listed == [(1, len(_PART_BYTES))], f"the upload must stay open with its part: {listed!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=manifest,
        MpuObjectSize=len(_PART_BYTES),
    )
    obj = s3.get_object(Bucket=bucket, Key=key)
    body = obj["Body"].read()
    assert body == _PART_BYTES, f"completed object holds {len(body)} bytes that differ from the part"
    assert obj["ContentLength"] == len(_PART_BYTES), f"ContentLength {obj['ContentLength']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
