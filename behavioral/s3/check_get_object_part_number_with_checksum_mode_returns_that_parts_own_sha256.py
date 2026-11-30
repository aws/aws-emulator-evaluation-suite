"""get-object-part-number-with-checksum-mode-returns-that-parts-own-sha256."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-part-number-with-checksum-mode-returns-that-parts-own-sha256"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "media/clip.bin"
_MIB = 1024 * 1024


def _ok_if_missing(fn, *codes):
    def cleanup():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return cleanup


def _b64_sha256(chunk: bytes) -> str:
    return base64.b64encode(hashlib.sha256(chunk).digest()).decode()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A part-number GET with checksum mode on a SHA-256 multipart object returns that part's
    bytes, its byte range, the object's part count and the SHA-256 of that part alone.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-partck-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_ok_if_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    pieces = [bytes([65 + (i % 26)]) * 1024 for i in range(5 * 1024)]
    first = b"".join(pieces)
    second = b"tail-segment:" + bytes(range(256)) * 12
    assert len(first) == 5 * _MIB, f"the first part is {len(first)} bytes, expected 5 MiB"

    upload = s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="SHA256")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(_ok_if_missing(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id), "NoSuchUpload"))
    done = []
    for number, chunk in ((1, first), (2, second)):
        sent = s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number,
                              Body=chunk, ChecksumAlgorithm="SHA256")
        done.append({"PartNumber": number, "ETag": sent["ETag"], "ChecksumSHA256": sent["ChecksumSHA256"]})
    s3.complete_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id,
                                 MultipartUpload={"Parts": done})
    ctx.on_cleanup(_ok_if_missing(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))

    total = len(first) + len(second)
    spans = {1: (0, len(first) - 1, first), 2: (len(first), total - 1, second)}
    for number, (lo, hi, chunk) in spans.items():
        got = s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=number, ChecksumMode="ENABLED")
        data = got["Body"].read()
        assert data == chunk, f"part {number} returned {len(data)} bytes that differ from the {len(chunk)} uploaded"
        assert got.get("ContentRange") == f"bytes {lo}-{hi}/{total}", (
            f"part {number} ContentRange was {got.get('ContentRange')!r}, expected 'bytes {lo}-{hi}/{total}'"
        )
        assert got.get("PartsCount") == 2, f"part {number} reported PartsCount {got.get('PartsCount')!r}, expected 2"
        own = _b64_sha256(chunk)
        assert got.get("ChecksumSHA256") == own, (
            f"part {number} carried ChecksumSHA256 {got.get('ChecksumSHA256')!r}, expected that part's {own!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
