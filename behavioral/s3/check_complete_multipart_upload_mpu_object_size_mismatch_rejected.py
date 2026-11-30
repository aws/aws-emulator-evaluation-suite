"""complete-multipart-upload-mpu-object-size-mismatch-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-mpu-object-size-mismatch-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_PART = b"one-part upload whose declared total is checked\n" * 20


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where a refusal was expected")


def _drop_bucket(s3, bucket):
    """Abort open uploads, delete objects, then the bucket; NoSuchBucket means already gone."""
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload whose x-amz-mp-object-size is not the parts' total fails 400
    InvalidRequest, creates no object and leaves the upload open; the true total completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpsz-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "assembled/declared-size.txt"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_PART
    )["ETag"]
    parts = {"Parts": [{"PartNumber": 1, "ETag": etag}]}
    total = len(_PART)

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts,
        MpuObjectSize=total + 1,
    ))
    assert got == (
        "InvalidRequest",
        f"The provided 'x-amz-mp-object-size' header value {total + 1} does not match what "
        f"was computed: {total}",
    ), f"completing with a declared size one byte over the {total}-byte total answered {got!r}"

    missing = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"GetObject after the refused completion answered {missing!r}"
    )
    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    assert [p["PartNumber"] for p in listed] == [1], (
        f"the upload's parts after the refusal are {[p['PartNumber'] for p in listed]!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts, MpuObjectSize=total,
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PART, f"the completed object holds {len(body)} bytes, expected {total}"


def _abort(s3, bucket, key, upload_id):
    """Abort the upload unless it already completed or was aborted."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
