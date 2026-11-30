"""upload-part-copy-refuses-a-part-one-byte-over-5-gib-and-takes-one-at-5-gib."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-refuses-a-part-one-byte-over-5-gib-and-takes-one-at-5-gib"
GROUP = "copy-limits"
SERVICES = ["s3"]

MIB = 1024 * 1024
PART_LIMIT = 5 * 1024 * MIB  # 5 GiB, the largest part a multipart upload accepts
BASE_BYTES = 5 * MIB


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


def _drop_bucket(s3, bucket: str) -> None:
    """Abort the bucket's open uploads and delete its objects before deleting it."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quadruple(s3, bucket: str, src: str, dst: str, last: bytes = b"") -> None:
    """Complete ``dst`` from four whole-object copies of ``src`` and an optional small last part."""
    uid = s3.create_multipart_upload(Bucket=bucket, Key=dst)["UploadId"]

    def one(n: int) -> dict:
        out = s3.upload_part_copy(
            Bucket=bucket, Key=dst, UploadId=uid, PartNumber=n,
            CopySource={"Bucket": bucket, "Key": src},
        )
        return {"PartNumber": n, "ETag": out["CopyPartResult"]["ETag"]}

    with ThreadPoolExecutor(max_workers=4) as pool:
        parts = list(pool.map(one, [1, 2, 3, 4]))
    if last:
        out = s3.upload_part(Bucket=bucket, Key=dst, UploadId=uid, PartNumber=5, Body=last)
        parts.append({"PartNumber": 5, "ETag": out["ETag"]})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=dst, UploadId=uid, MultipartUpload={"Parts": parts}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPartCopy takes a copied part of exactly 5 GiB and refuses one a byte larger, by range
    or whole source, recording no such part: a part is at most 5 GiB however it is supplied.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html
    """
    s3 = ctx.client("s3", config=Config(read_timeout=900, retries={"max_attempts": 3}))
    bucket = ctx.unique_name("sim2real-partlim-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object(Bucket=bucket, Key="base", Body=b"\x3c" * BASE_BYTES)
    prev = "base"
    for level in range(1, 5):  # 5 MiB -> 20 -> 80 -> 320 -> 1280 MiB
        _quadruple(s3, bucket, prev, f"level-{level}")
        prev = f"level-{level}"
    _quadruple(s3, bucket, prev, "big", last=b"#")
    big = s3.head_object(Bucket=bucket, Key="big")["ContentLength"]
    assert big == PART_LIMIT + 1, f"the assembled source holds {big!r} bytes, not {PART_LIMIT + 1}"

    target = "target"
    uid = s3.create_multipart_upload(Bucket=bucket, Key=target)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=uid: s3.abort_multipart_upload(Bucket=bucket, Key=target, UploadId=u),
        "NoSuchUpload", "NoSuchBucket",
    ))
    source = {"Bucket": bucket, "Key": "big"}

    s3.upload_part_copy(Bucket=bucket, Key=target, UploadId=uid, PartNumber=1,
                        CopySource=source, CopySourceRange=f"bytes=0-{PART_LIMIT - 1}")

    expected = (
        "InvalidRequest",
        "The specified copy source is larger than the maximum allowable size for a copy "
        f"source: {PART_LIMIT}",
    )
    ranged = _code_and_message(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=target, UploadId=uid, PartNumber=2,
        CopySource=source, CopySourceRange=f"bytes=0-{PART_LIMIT}",
    ))
    assert ranged == expected, f"a {PART_LIMIT + 1}-byte ranged part copy answered {ranged!r}"
    whole = _code_and_message(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=target, UploadId=uid, PartNumber=3, CopySource=source,
    ))
    assert whole == expected, f"copying the whole {PART_LIMIT + 1}-byte source answered {whole!r}"

    listed = s3.list_parts(Bucket=bucket, Key=target, UploadId=uid)
    parts = {p["PartNumber"]: p["Size"] for p in listed.get("Parts", [])}
    assert parts == {1: PART_LIMIT}, (
        f"ListParts shows {parts!r}; expected only part 1 of {PART_LIMIT} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
