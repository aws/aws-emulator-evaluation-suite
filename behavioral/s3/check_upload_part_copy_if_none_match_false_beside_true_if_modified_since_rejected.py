"""upload-part-copy-if-none-match-false-beside-true-if-modified-since-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-if-none-match-false-beside-true-if-modified-since-rejected"
GROUP = "conditional-copy"
SERVICES = ["s3"]

_SOURCE_BYTES = b"ledger-row-0001;ledger-row-0002;ledger-row-0003;ledger-row-0004\n"
_NOT_HELD = (412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")
_OTHER_ETAG = '"00000000000000000000000000000000"'


def _refusal(fn):
    """(HTTP status, Code, Message) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the copy to be refused, but it was accepted: {result!r}")


def _empty_and_drop(s3, bucket):
    """Abort open uploads, delete every object, then the bucket; only NoSuchBucket means gone."""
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


def _abort(s3, bucket, key, upload_id):
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy refuses with 412 when copy-source-if-none-match is false even though
    copy-source-if-modified-since is true, adds no part, and copies once the ETag differs.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-upcnm-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="source/ledger.txt", Body=_SOURCE_BYTES)
    head = s3.head_object(Bucket=bucket, Key="source/ledger.txt")
    etag = head["ETag"]
    a_day_before = head["LastModified"] - datetime.timedelta(days=1)
    copy_source = {"Bucket": bucket, "Key": "source/ledger.txt"}

    key = "assembled/ledger.txt"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))

    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, CopySource=copy_source,
        CopySourceIfNoneMatch=etag, CopySourceIfModifiedSince=a_day_before,
    ))
    assert got == _NOT_HELD, f"if-none-match false with if-modified-since true: expected {_NOT_HELD!r}, got {got!r}"

    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    assert parts == [], f"the refused copy must add no part, ListParts shows {parts!r}"

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, CopySource=copy_source,
        CopySourceIfNoneMatch=_OTHER_ETAG, CopySourceIfModifiedSince=a_day_before,
    )["CopyPartResult"]
    assert copied["ETag"] == etag, f"whole-object part copy ETag {copied['ETag']!r}, source ETag {etag!r}"

    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    listed = [(p["PartNumber"], p["Size"], p["ETag"]) for p in parts]
    assert listed == [(1, len(_SOURCE_BYTES), etag)], f"ListParts after the accepted copy: {listed!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"]}]},
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _SOURCE_BYTES, f"assembled object holds {body!r}, expected the source bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
