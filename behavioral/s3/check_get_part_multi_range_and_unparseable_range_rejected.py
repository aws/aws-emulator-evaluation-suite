"""get-part-multi-range-and-unparseable-range-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-multi-range-and-unparseable-range-rejected"
GROUP = "multipart_reads"
SERVICES = ["s3"]

_KEY = "exports/rollup.csv"
_PART = b"region,units\nnorth,1400\nsouth,975\neast,1210\nwest,860\n"
_BAD_RANGE = ("refused", 400, "InvalidArgument", "The requested range is not valid.")


def _abort_quietly(s3, bucket: str, upload_id: str) -> None:
    """Abort the upload unless it is already gone."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchUpload":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object in ``bucket`` and the bucket itself; a missing bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _read(s3, bucket: str, upload_id: str, rng: str | None):
    """What reading part 1 with Range ``rng`` gives: the bytes served, or the refusal."""
    extra = {"Range": rng} if rng is not None else {}
    try:
        resp = s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, **extra)
    except ClientError as exc:
        err = exc.response["Error"]
        return ("refused", exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    return ("served", resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read(),
            resp.get("ContentRange"))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetPart serves one byte range, cutting one that runs past the part at its last byte, but
    refuses a Range naming two byte ranges or no parseable range with 400 InvalidArgument.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-gpmr-")
    spec = {"Bucket": bucket}
    # Only outside us-east-1 does CreateBucket take a LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    ctx.on_cleanup(lambda: _abort_quietly(s3, bucket, upload_id))
    s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_PART)
    size = len(_PART)

    first = 13
    got = _read(s3, bucket, upload_id, f"bytes={first}-{size + 40}")
    want = ("served", 206, _PART[first:], f"bytes {first}-{size - 1}/{size}")
    assert got == want, f"a single range running past the part answered {got!r}, expected {want!r}"

    got = _read(s3, bucket, upload_id, f"bytes=0-5,{first}-17")
    assert got == _BAD_RANGE, f"a two-range request answered {got!r}, expected {_BAD_RANGE!r}"

    got = _read(s3, bucket, upload_id, "bytes=five-ten")
    assert got == _BAD_RANGE, f"an unparseable range answered {got!r}, expected {_BAD_RANGE!r}"

    got = _read(s3, bucket, upload_id, None)
    assert got == ("served", 200, _PART, None), (
        f"after the refusals a plain read of the part answered {got!r}, expected all {size} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
