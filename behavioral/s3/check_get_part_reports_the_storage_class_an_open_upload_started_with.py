"""get-part-reports-the-storage-class-an-open-upload-started-with."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-reports-the-storage-class-an-open-upload-started-with"
GROUP = "default-storage-class"
SERVICES = ["s3"]


def _gone_ok(action, *codes: str):
    """Wrap a delete so that only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _put_default(s3, bucket: str, storage_class: str) -> None:
    s3.put_bucket_default_storage_class(
        Bucket=bucket, DefaultStorageClassConfiguration={"DefaultStorageClass": storage_class}
    )


def _listed_class(s3, bucket: str, key: str) -> str | None:
    listed = s3.list_objects_v2(Bucket=bucket, Prefix=key).get("Contents", [])
    matches = [o.get("StorageClass") for o in listed if o["Key"] == key]
    assert len(matches) == 1, f"listing {key!r} found {len(matches)} entries"
    return matches[0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An upload created under an INTELLIGENT_TIERING bucket default keeps that class after the
    default returns to STANDARD: GetPart reports it while the upload is IN_PROGRESS and once it is
    COMPLETED, while an object written after the change is stored as STANDARD.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpcls-")
    key = "tiered/upload.bin"
    later_key = "plain/after-revert.txt"
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _put_default(s3, bucket, "INTELLIGENT_TIERING")
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    _put_default(s3, bucket, "STANDARD")
    stored = s3.get_bucket_default_storage_class(Bucket=bucket)
    current = stored["DefaultStorageClassConfiguration"]["DefaultStorageClass"]
    assert current == "STANDARD", f"the reverted default read back as {current!r}"

    payload = b"bytes for a part uploaded after the default changed"
    etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=payload
    )["ETag"]

    open_read = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1)
    open_body = open_read["Body"].read()
    assert open_read.get("MultipartUploadStatus") == "IN_PROGRESS", (
        f"the open upload reported status {open_read.get('MultipartUploadStatus')!r}"
    )
    assert open_read.get("StorageClass") == "INTELLIGENT_TIERING", (
        f"the open upload's part reported class {open_read.get('StorageClass')!r}"
    )
    assert open_read["ETag"] == etag, "the open upload's part ETag differs from UploadPart's"
    assert open_body == payload, f"the open upload served {open_body!r}"

    s3.put_object(Bucket=bucket, Key=later_key, Body=b"written under the STANDARD default")
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=later_key), "NoSuchKey"))
    later_class = _listed_class(s3, bucket, later_key)
    assert later_class == "STANDARD", f"an object written after the revert lists as {later_class!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    done = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1)
    done_body = done["Body"].read()
    assert done.get("MultipartUploadStatus") == "COMPLETED", (
        f"the completed upload reported status {done.get('MultipartUploadStatus')!r}"
    )
    assert done.get("StorageClass") == "INTELLIGENT_TIERING", (
        f"the completed part reported class {done.get('StorageClass')!r}"
    )
    assert done_body == payload, f"the completed upload served {done_body!r}"

    head_class = s3.head_object(Bucket=bucket, Key=key).get("StorageClass")
    assert head_class == "INTELLIGENT_TIERING", f"HeadObject reports class {head_class!r}"
    listed = _listed_class(s3, bucket, key)
    assert listed == "INTELLIGENT_TIERING", f"the completed object lists as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
