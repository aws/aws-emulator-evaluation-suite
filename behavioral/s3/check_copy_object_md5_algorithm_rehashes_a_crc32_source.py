"""copy-object-md5-algorithm-rehashes-a-crc32-source."""
from __future__ import annotations

import base64
import hashlib
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-md5-algorithm-rehashes-a-crc32-source"
GROUP = "checksums"
SERVICES = ["s3"]

_REPORT = b"".join(f"row {n:03d},station-{n % 9},reading={n * 13 % 97}\n".encode() for n in range(220))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-md5copy-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject with x-amz-checksum-algorithm MD5 stores the copy with an MD5 checksum S3 computes
    over the copied bytes in place of the source's CRC32, and the source keeps only its CRC32.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    source, target = "raw/readings.csv", "curated/readings.csv"

    s3.put_object(Bucket=bucket, Key=source, Body=_REPORT, ChecksumAlgorithm="CRC32")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=source), "NoSuchKey"))
    src_head = s3.head_object(Bucket=bucket, Key=source, ChecksumMode="ENABLED")
    crc32 = base64.b64encode(zlib.crc32(_REPORT).to_bytes(4, "big")).decode()
    assert (src_head.get("ChecksumCRC32"), src_head.get("ChecksumMD5")) == (crc32, None), (
        f"the source reports ChecksumCRC32 {src_head.get('ChecksumCRC32')!r} and ChecksumMD5 "
        f"{src_head.get('ChecksumMD5')!r}; expected the CRC32 {crc32!r} of the written bytes and no MD5")

    copied = s3.copy_object(Bucket=bucket, Key=target, CopySource={"Bucket": bucket, "Key": source},
                            ChecksumAlgorithm="MD5")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=target), "NoSuchKey"))
    want = base64.b64encode(hashlib.md5(_REPORT).digest()).decode()
    result = copied["CopyObjectResult"]
    assert result.get("ChecksumMD5") == want, (
        f"CopyObjectResult carries ChecksumMD5 {result.get('ChecksumMD5')!r}, expected {want!r}")

    dst_head = s3.head_object(Bucket=bucket, Key=target, ChecksumMode="ENABLED")
    assert (dst_head.get("ChecksumMD5"), dst_head.get("ChecksumCRC32"), dst_head.get("ChecksumType")) == (
        want, None, "FULL_OBJECT"), (
        f"the copy reports ChecksumMD5 {dst_head.get('ChecksumMD5')!r}, ChecksumCRC32 "
        f"{dst_head.get('ChecksumCRC32')!r}, type {dst_head.get('ChecksumType')!r}; expected "
        f"{want!r}, no CRC32 and 'FULL_OBJECT'")

    body = s3.get_object(Bucket=bucket, Key=target)["Body"].read()
    assert body == _REPORT, f"the copy holds {len(body)} bytes that differ from the {len(_REPORT)}-byte source"

    after = s3.head_object(Bucket=bucket, Key=source, ChecksumMode="ENABLED")
    assert (after.get("ChecksumCRC32"), after.get("ChecksumMD5")) == (crc32, None), (
        f"after the copy the source reports ChecksumCRC32 {after.get('ChecksumCRC32')!r} and "
        f"ChecksumMD5 {after.get('ChecksumMD5')!r}; it must be unchanged")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
