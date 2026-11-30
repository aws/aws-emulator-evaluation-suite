"""copy-object-refuses-a-source-one-byte-over-5-gib-and-copies-one-at-5-gib."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-refuses-a-source-one-byte-over-5-gib-and-copies-one-at-5-gib"
GROUP = "copy-limits"
SERVICES = ["s3"]

MIB = 1024 * 1024
COPY_LIMIT = 5 * 1024 * MIB  # 5 GiB, the largest source one CopyObject request copies
SEED_BYTES = 5 * MIB
PROBE = 64  # bytes read back from each sampled range of the copy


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


def _empty_and_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket itself."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _head_code(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


def _assemble(s3, bucket: str, src: str, dst: str, tail: bytes = b"") -> None:
    """Write ``dst`` as four server-side copies of ``src``, plus ``tail`` as a last part."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=dst)["UploadId"]

    def copy_part(n: int) -> dict:
        r = s3.upload_part_copy(
            Bucket=bucket, Key=dst, UploadId=upload_id, PartNumber=n,
            CopySource={"Bucket": bucket, "Key": src},
        )
        return {"PartNumber": n, "ETag": r["CopyPartResult"]["ETag"]}

    with ThreadPoolExecutor(max_workers=4) as pool:
        parts = list(pool.map(copy_part, range(1, 5)))
    if tail:
        r = s3.upload_part(Bucket=bucket, Key=dst, UploadId=upload_id, PartNumber=5, Body=tail)
        parts.append({"PartNumber": 5, "ETag": r["ETag"]})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=dst, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject copies a source of exactly 5 GiB in one request, byte for byte, and refuses one
    a byte larger, writing nothing at the destination.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3", config=Config(read_timeout=900, retries={"max_attempts": 3}))
    bucket = ctx.unique_name("sim2real-cpylim-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object(Bucket=bucket, Key="seed", Body=b"\x5a" * SEED_BYTES)
    src = "seed"
    for step in range(1, 5):  # 5 MiB -> 20 -> 80 -> 320 -> 1280 MiB
        dst = f"grow-{step}"
        _assemble(s3, bucket, src, dst)
        src = dst
    _assemble(s3, bucket, src, "at-limit")
    _assemble(s3, bucket, src, "over-limit", tail=b"!")

    sizes = {k: s3.head_object(Bucket=bucket, Key=k)["ContentLength"]
             for k in ("at-limit", "over-limit")}
    assert sizes == {"at-limit": COPY_LIMIT, "over-limit": COPY_LIMIT + 1}, (
        f"assembled sources have sizes {sizes!r}, expected {COPY_LIMIT} and {COPY_LIMIT + 1}"
    )

    s3.copy_object(Bucket=bucket, Key="copy-of-at-limit",
                   CopySource={"Bucket": bucket, "Key": "at-limit"})
    copied = s3.head_object(Bucket=bucket, Key="copy-of-at-limit")
    assert copied["ContentLength"] == COPY_LIMIT, (
        f"the 5 GiB copy has ContentLength {copied['ContentLength']!r}, expected {COPY_LIMIT}"
    )
    for span in (f"bytes=0-{PROBE - 1}", f"bytes={COPY_LIMIT // 2}-{COPY_LIMIT // 2 + PROBE - 1}",
                 f"bytes=-{PROBE}"):
        read = s3.get_object(Bucket=bucket, Key="copy-of-at-limit", Range=span)["Body"].read()
        assert read == b"\x5a" * PROBE, (
            f"range {span} of the 5 GiB copy read {len(read)} bytes, "
            f"{read.count(0x5A)} of them the source's 0x5a"
        )

    got = _refusal(lambda: s3.copy_object(
        Bucket=bucket, Key="copy-of-over-limit",
        CopySource={"Bucket": bucket, "Key": "over-limit"},
    ))
    assert got == (
        "InvalidRequest",
        f"The specified copy source is larger than the maximum allowable size for a copy "
        f"source: {COPY_LIMIT}",
    ), f"copying a {COPY_LIMIT + 1}-byte source answered {got!r}"

    absent = _head_code(s3, bucket, "copy-of-over-limit")
    assert absent == "404", f"HeadObject on the refused copy's key answered {absent!r}, expected 404"
    source = s3.head_object(Bucket=bucket, Key="over-limit")["ContentLength"]
    assert source == COPY_LIMIT + 1, f"the refused copy's source now has {source!r} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
