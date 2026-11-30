"""create-multipart-upload-in-express-onezone-class-on-a-general-purpose-bucket-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multipart-upload-in-express-onezone-class-on-a-general-purpose-bucket-rejected"
GROUP = "storage-class"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    """Abort uploads still open, delete the objects, then delete the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; if it is accepted, fail naming the answer."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, got {res!r}")


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key):
        ids += [u["UploadId"] for u in page.get("Uploads", []) if u["Key"] == key]
    return ids


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A general purpose bucket refuses to start a multipart upload in the S3 Express One Zone
    class and opens no upload; one started in ONEZONE_IA completes into an object of that class.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-class-intro.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpuexp-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    key = "assembled.bin"
    got = _rejection(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key=key, StorageClass="EXPRESS_ONEZONE",
    ))
    assert got == ("InvalidStorageClass", "The storage class you specified is not valid"), (
        f"CreateMultipartUpload in EXPRESS_ONEZONE answered {got!r}"
    )
    stray = _open_uploads(s3, bucket, key)
    assert stray == [], f"the refused request left {len(stray)} open upload(s) for {key!r}"

    uid = s3.create_multipart_upload(Bucket=bucket, Key=key, StorageClass="ONEZONE_IA")["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=uid: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=u),
        "NoSuchUpload", "NoSuchBucket",
    ))
    listed = _open_uploads(s3, bucket, key)
    assert listed == [uid], (
        f"after one accepted start, {key!r} lists {len(listed)} open upload(s), expected only it"
    )
    chunk = b"single small final part"
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=1, Body=chunk)["ETag"]
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=uid,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]},
    )
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "ONEZONE_IA", (
        f"the completed upload has class {head.get('StorageClass')!r}, expected ONEZONE_IA"
    )
    back = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert back == chunk, f"the completed object read back as {back!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
