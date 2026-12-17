"""get-part-returns-each-part-of-a-completed-upload-byte-for-byte."""
from __future__ import annotations

import base64
import os
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-returns-each-part-of-a-completed-upload-byte-for-byte"
GROUP = "get-part"
SERVICES = ["s3"]

_MIN_PART = 5 * 1024 * 1024  # every part but the last must be at least 5 MiB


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


def _crc32_b64(data: bytes) -> str:
    return base64.b64encode(zlib.crc32(data).to_bytes(4, "big")).decode()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetPart on a completed two-part upload returns each part's exact bytes, its upload ETag and
    CRC32, status COMPLETED, and a byte range within the second part.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpart-")
    key = "assembled/object.bin"
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    parts = [os.urandom(_MIN_PART), os.urandom(4096)]
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    etags = []
    for number, data in enumerate(parts, 1):
        out = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
                             Body=data, ChecksumAlgorithm="CRC32")
        etags.append(out["ETag"])
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": n, "ETag": e, "ChecksumCRC32": _crc32_b64(d)}
            for n, (e, d) in enumerate(zip(etags, parts), 1)
        ]},
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    for number, data in enumerate(parts, 1):
        got = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
                          ChecksumMode="ENABLED")
        body = got["Body"].read()
        assert body == data, (
            f"part {number}: {len(body)} bytes came back, expected the {len(data)} uploaded bytes"
        )
        assert got["ContentLength"] == len(data), f"part {number} ContentLength {got['ContentLength']!r}"
        assert got["ETag"] == etags[number - 1], (
            f"part {number} ETag {got['ETag']!r}, UploadPart returned {etags[number - 1]!r}"
        )
        assert got.get("MultipartUploadStatus") == "COMPLETED", (
            f"part {number} status {got.get('MultipartUploadStatus')!r}"
        )
        assert got.get("ChecksumCRC32") == _crc32_b64(data), (
            f"part {number} CRC32 {got.get('ChecksumCRC32')!r}, expected {_crc32_b64(data)!r}"
        )

    ranged = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2,
                         Range="bytes=100-199")
    window = ranged["Body"].read()
    assert window == parts[1][100:200], f"the ranged read returned {len(window)} non-matching bytes"
    assert ranged.get("ContentRange") == f"bytes 100-199/{len(parts[1])}", (
        f"ContentRange {ranged.get('ContentRange')!r}"
    )

    whole = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert whole == parts[0] + parts[1], f"the object is {len(whole)} bytes, not the two parts joined"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
