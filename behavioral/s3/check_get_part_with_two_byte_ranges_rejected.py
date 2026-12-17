"""get-part-with-two-byte-ranges-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-with-two-byte-ranges-rejected"
GROUP = "ranges"
SERVICES = ["s3"]


def _remove_bucket(s3, name: str) -> None:
    """Abort uploads, delete keys, delete the bucket; a missing bucket is already gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for upload in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=name, Key=upload["Key"], UploadId=upload["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=entry["Key"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _code_and_message(call):
    """The (status, code, message) a refused call raises; an accepted call fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    raise AssertionError(
        f"expected a refusal, got HTTP {got['ResponseMetadata']['HTTPStatusCode']} "
        f"with ContentRange={got.get('ContentRange')!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart refuses a Range naming two byte ranges with 400 InvalidArgument, while one range of
    the same part is served and GetObject answers the identical header with the whole object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpmulti-")
    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "exports/inventory.csv"
    content = b"sku,qty\n" + b"".join(f"item-{n:04d},{n % 17}\n".encode() for n in range(60))
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=content)["ETag"]
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                 MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})

    single = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                         Range="bytes=8-17")
    piece = single["Body"].read()
    assert piece == content[8:18], f"the single range read back {piece!r}, expected {content[8:18]!r}"
    assert single.get("ContentRange") == f"bytes 8-17/{len(content)}", (
        f"the single range came with ContentRange {single.get('ContentRange')!r}"
    )

    two = "bytes=0-3,8-17"
    status, code, message = _code_and_message(lambda: s3.get_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Range=two))
    assert (status, code) == (400, "InvalidArgument"), (
        f"GetPart with Range {two!r} answered {status} {code!r}, expected 400 InvalidArgument"
    )
    assert message == "The requested range is not valid.", f"the refusal message was {message!r}"

    whole = s3.get_object(Bucket=bucket, Key=key, Range=two)
    served = whole["Body"].read()
    assert whole["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"GetObject with Range {two!r} answered HTTP {whole['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert served == content, (
        f"GetObject with two ranges served {len(served)} bytes, expected the whole {len(content)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
