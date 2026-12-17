"""get-part-range-starting-at-the-part-length-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-range-starting-at-the-part-length-rejected"
GROUP = "ranges"
SERVICES = ["s3"]

_FIRST_LEN = 5 * 1024 * 1024


def _empty_then_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every key, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for item in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=item["Key"], UploadId=item["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """(HTTP status, code, message) of a refused call; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(
        f"the call was expected to be refused but answered HTTP "
        f"{answer['ResponseMetadata']['HTTPStatusCode']} ContentRange={answer.get('ContentRange')!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart measures Range against the part alone: a range starting at the part's length is
    refused with 416 InvalidRange, though that offset is a readable byte of the completed object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpstart-")
    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger/2024/archive.dat"
    first = bytes((n * 13 + 5) % 256 for n in range(_FIRST_LEN))
    second = b"tail segment of the archive\n" * 40
    started = s3.create_multipart_upload(Bucket=bucket, Key=key)
    upload_id = started["UploadId"]
    etags = []
    for number, chunk in ((1, first), (2, second)):
        etags.append(s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                                    PartNumber=number, Body=chunk)["ETag"])
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={
        "Parts": [{"PartNumber": n, "ETag": e} for n, e in zip((1, 2), etags)]})

    last = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                       Range=f"bytes={_FIRST_LEN - 1}-")
    last_body = last["Body"].read()
    assert last_body == first[-1:], f"the part's final byte read back as {last_body!r}"
    want_range = f"bytes {_FIRST_LEN - 1}-{_FIRST_LEN - 1}/{_FIRST_LEN}"
    assert last.get("ContentRange") == want_range, (
        f"the part's final byte came with ContentRange {last.get('ContentRange')!r}, expected {want_range!r}"
    )

    status, code, message = _refusal(lambda: s3.get_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Range=f"bytes={_FIRST_LEN}-"))
    assert (status, code) == (416, "InvalidRange"), (
        f"a range starting at the part length answered {status} {code!r}, expected 416 InvalidRange"
    )
    assert message == "The requested range is not satisfiable", (
        f"the InvalidRange message was {message!r}"
    )

    whole = s3.get_object(Bucket=bucket, Key=key, Range=f"bytes={_FIRST_LEN}-{_FIRST_LEN + 9}")
    spill = whole["Body"].read()
    assert spill == second[:10], (
        f"the object byte at that offset read {spill!r}, expected the second part's {second[:10]!r}"
    )
    size = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
    assert size == _FIRST_LEN + len(second), (
        f"the object is {size} bytes after the refused read, expected {_FIRST_LEN + len(second)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
