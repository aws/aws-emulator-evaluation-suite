"""upload-part-copy-from-an-unrestored-glacier-source-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-from-an-unrestored-glacier-source-rejected"
GROUP = "storage_classes"
SERVICES = ["s3"]


def _drop_bucket(s3, bucket: str) -> None:
    """Delete each object left in ``bucket`` and then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort the upload unless it already completed or was aborted."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy from an unrestored GLACIER object is refused with InvalidObjectState and adds
    no part, while the same upload copies a STANDARD source and completes to exactly its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-upcglac-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    frozen_key, live_key, target_key = "src/frozen.bin", "src/live.bin", "dst/assembled.bin"
    live_bytes = b"live-source-payload-" * 8
    s3.put_object(Bucket=bucket, Key=frozen_key, Body=b"archived-source-payload-" * 8,
                  StorageClass="GLACIER")
    s3.put_object(Bucket=bucket, Key=live_key, Body=live_bytes)
    frozen_head = s3.head_object(Bucket=bucket, Key=frozen_key)
    assert frozen_head.get("StorageClass") == "GLACIER" and "Restore" not in frozen_head, (
        f"archived source reads StorageClass={frozen_head.get('StorageClass')!r}, "
        f"Restore={frozen_head.get('Restore')!r}"
    )

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=target_key)["UploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _abort(s3, bucket, target_key, uid))

    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=target_key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": frozen_key}))
    assert got == ("InvalidObjectState",
                   "Operation is not valid for the source object's storage class"), (
        f"UploadPartCopy from the archived source answered {got!r}"
    )

    parts = s3.list_parts(Bucket=bucket, Key=target_key, UploadId=upload_id).get("Parts", [])
    assert parts == [], f"the refused copy left {len(parts)} part(s) on the upload: {parts!r}"

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=target_key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": live_key})["CopyPartResult"]
    listed = s3.list_parts(Bucket=bucket, Key=target_key, UploadId=upload_id).get("Parts", [])
    assert [(p["PartNumber"], p["Size"]) for p in listed] == [(1, len(live_bytes))], (
        f"after the STANDARD copy the upload lists {[(p['PartNumber'], p['Size']) for p in listed]!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=target_key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"]}]})
    body = s3.get_object(Bucket=bucket, Key=target_key)["Body"].read()
    assert body == live_bytes, (
        f"assembled object is {len(body)} bytes and differs from the {len(live_bytes)}-byte source"
    )

    still = s3.head_object(Bucket=bucket, Key=frozen_key)
    assert still.get("StorageClass") == "GLACIER" and "Restore" not in still, (
        f"the refused copy changed the archived source: StorageClass={still.get('StorageClass')!r}, "
        f"Restore={still.get('Restore')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
