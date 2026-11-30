"""directory-bucket-delete-with-an-open-multipart-upload-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-an-open-multipart-upload-rejected"
GROUP = "validation"
SERVICES = ["s3"]

# Zone IDs offering S3 Express One Zone; a directory bucket's name carries one of them.
_AZ_ID_FOR = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az4",
}


def _code_and_message(fn):
    """What ``fn`` is refused with, as (code, message); a call that goes through raises."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {value!r}")


def _delete_bucket_if_present(ctrl, bucket):
    try:
        ctrl.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_if_open(zonal, bucket, key, upload_id):
    try:
        zonal.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchUpload"):
            raise


def _delete_key_if_present(zonal, bucket, key):
    try:
        zonal.delete_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise


def _open_uploads(zonal, bucket):
    pages = zonal.get_paginator("list_multipart_uploads").paginate(Bucket=bucket)
    return [u["UploadId"] for page in pages for u in page.get("Uploads", [])]


def _listed(ctrl, bucket):
    pages = ctrl.get_paginator("list_directory_buckets").paginate()
    return any(b["Name"] == bucket for page in pages for b in page.get("Buckets", []))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A directory bucket that lists no objects but holds an in-progress multipart upload refuses
    DeleteBucket and keeps the upload; after AbortMultipartUpload the same delete succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-delete.html
    """
    zone = _AZ_ID_FOR.get(ctx.region)
    assert zone, f"no directory-bucket zone ID listed for region {ctx.region!r}"
    ctrl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    zonal = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-dbmpu-')}--{zone}--x-s3"
    key = "uploads/video-part-set.bin"

    ctrl.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _delete_bucket_if_present(ctrl, bucket))
    upload_id = zonal.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda: _abort_if_open(zonal, bucket, key, upload_id))
    zonal.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=b"p" * 1024)

    objects = zonal.list_objects_v2(Bucket=bucket)
    assert objects.get("KeyCount") == 0, f"an open upload surfaced as objects {objects.get('Contents')!r}"

    got = _code_and_message(lambda: ctrl.delete_bucket(Bucket=bucket))
    code, message = got
    assert code == "BucketNotEmpty", f"DeleteBucket with an open multipart upload answered {got!r}"
    assert message == "The bucket you tried to delete is not empty", f"the refusal's message was {message!r}"

    assert _listed(ctrl, bucket), "the refused DeleteBucket removed the bucket from ListDirectoryBuckets"
    uploads = _open_uploads(zonal, bucket)
    assert uploads == [upload_id], f"after the refused delete the open uploads were {uploads!r}"

    zonal.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    assert _open_uploads(zonal, bucket) == [], "AbortMultipartUpload left the upload listed"
    ctrl.delete_bucket(Bucket=bucket)

    # A deleted bucket may stay listed for a while, but it serves no further request.
    ctx.on_cleanup(lambda: _delete_key_if_present(zonal, bucket, "after-delete.txt"))
    gone_code, gone_message = _code_and_message(lambda: zonal.put_object(Bucket=bucket, Key="after-delete.txt", Body=b"x"))
    assert gone_code == "NoSuchBucket", f"a write to the deleted bucket answered code {gone_code!r}"
    assert gone_message == "The specified bucket does not exist.", (
        f"a write to the deleted bucket answered message {gone_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
