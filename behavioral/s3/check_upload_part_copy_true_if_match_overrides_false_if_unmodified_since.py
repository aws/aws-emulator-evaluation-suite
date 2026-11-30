"""upload-part-copy-true-if-match-overrides-false-if-unmodified-since."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-true-if-match-overrides-false-if-unmodified-since"
GROUP = "conditional-copy"
SERVICES = ["s3"]

_SOURCE_BYTES = b"inventory|sku-4471|qty=12|bin=C7\ninventory|sku-4472|qty=3|bin=C8\n"
_NOT_HELD = ("PreconditionFailed", "At least one of the pre-conditions you specified did not hold")


def _refusal(fn):
    """(Code, Message) of the ClientError fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the copy to be refused, but it was accepted: {result!r}")


def _drop_bucket(s3, bucket):
    """Abort uploads, delete objects, delete the bucket; anything but NoSuchBucket raises."""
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


def _abort_upload(s3, bucket, key, upload_id):
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A false copy-source-if-unmodified-since alone refuses UploadPartCopy, but beside a true
    copy-source-if-match the part is copied and the completed object holds the source bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-upcim-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    src_key = "stock/inventory.psv"
    s3.put_object(Bucket=bucket, Key=src_key, Body=_SOURCE_BYTES)
    head = s3.head_object(Bucket=bucket, Key=src_key)
    etag = head["ETag"]
    before_write = head["LastModified"] - datetime.timedelta(days=1)
    source = {"Bucket": bucket, "Key": src_key}

    dest = "copies/inventory.psv"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=dest)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort_upload(s3, bucket, dest, u))

    alone = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=dest, UploadId=upload_id, PartNumber=1, CopySource=source,
        CopySourceIfUnmodifiedSince=before_write,
    ))
    assert alone == _NOT_HELD, f"a false if-unmodified-since alone: expected {_NOT_HELD!r}, got {alone!r}"
    parts = s3.list_parts(Bucket=bucket, Key=dest, UploadId=upload_id).get("Parts", [])
    assert parts == [], f"the refused copy must add no part, ListParts shows {parts!r}"

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=dest, UploadId=upload_id, PartNumber=1, CopySource=source,
        CopySourceIfMatch=etag, CopySourceIfUnmodifiedSince=before_write,
    )["CopyPartResult"]
    assert copied["ETag"] == etag, f"copied part ETag {copied['ETag']!r}, source ETag {etag!r}"

    parts = s3.list_parts(Bucket=bucket, Key=dest, UploadId=upload_id)["Parts"]
    listed = [(p["PartNumber"], p["Size"]) for p in parts]
    assert listed == [(1, len(_SOURCE_BYTES))], f"ListParts after the accepted copy: {listed!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=dest, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"]}]},
    )
    body = s3.get_object(Bucket=bucket, Key=dest)["Body"].read()
    assert body == _SOURCE_BYTES, f"completed object holds {body!r}, expected the source bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
