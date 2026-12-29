"""sha512-upload-built-by-part-copy-completes-to-the-composite-of-its-range-digests."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sha512-upload-built-by-part-copy-completes-to-the-composite-of-its-range-digests"
GROUP = "checksums"
SERVICES = ["s3"]

_FIRST_PART = 5 * 1024 * 1024
_TAIL = 70_001


def _b64_sha512(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _source_bytes() -> bytes:
    """Deterministic, non-repeating-per-block content so a misplaced range changes the digest."""
    block = bytearray()
    counter = 0
    while len(block) < _FIRST_PART + _TAIL:
        block += hashlib.sha256(f"ledger-row-{counter}".encode()).digest()
        counter += 1
    return bytes(block[: _FIRST_PART + _TAIL])


def _guarded(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Parts copied into a SHA512 multipart upload each carry the SHA-512 of their source range, and
    the completed object reports the SHA-512 of those part digests suffixed -2, as COMPOSITE.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pcsha512-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guarded(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source_key = "inputs/ledger.bin"
    data = _source_bytes()
    s3.put_object(Bucket=bucket, Key=source_key, Body=data)
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=bucket, Key=source_key),
                            "NoSuchKey"))

    target_key = "outputs/ledger-copy.bin"
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=target_key, ChecksumAlgorithm="SHA512"
    )["UploadId"]
    ctx.on_cleanup(_guarded(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=target_key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    assert isinstance(upload_id, str) and 0 < len(upload_id.encode()) <= 1024, (
        f"CreateMultipartUpload returned an UploadId of type {type(upload_id).__name__} and "
        f"length {len(upload_id) if isinstance(upload_id, str) else 'n/a'}, expected a non-empty "
        "string of at most 1024 bytes"
    )

    ranges = [(0, _FIRST_PART - 1), (_FIRST_PART, len(data) - 1)]
    parts = []
    for number, (first, last) in enumerate(ranges, start=1):
        result = s3.upload_part_copy(
            Bucket=bucket, Key=target_key, UploadId=upload_id, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": source_key},
            CopySourceRange=f"bytes={first}-{last}",
        )["CopyPartResult"]
        want = _b64_sha512(data[first:last + 1])
        got = result.get("ChecksumSHA512")
        assert got == want, (
            f"UploadPartCopy part {number} (bytes {first}-{last}) returned ChecksumSHA512 "
            f"{got!r}, expected the SHA-512 of that range {want!r}"
        )
        etag = result.get("ETag")
        assert isinstance(etag, str) and re.fullmatch(r'"[0-9a-f]{32}"', etag), (
            f"UploadPartCopy part {number} returned ETag {etag!r}, expected a quoted "
            "32-digit lowercase hex digest"
        )
        parts.append({"PartNumber": number, "ETag": etag, "ChecksumSHA512": got})

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=target_key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=bucket, Key=target_key),
                            "NoSuchKey"))
    joined = b"".join(base64.b64decode(p["ChecksumSHA512"]) for p in parts)
    composite = f"{_b64_sha512(joined)}-{len(parts)}"
    assert done.get("ChecksumSHA512") == composite, (
        f"CompleteMultipartUpload returned ChecksumSHA512 {done.get('ChecksumSHA512')!r}, "
        f"expected the composite {composite!r}"
    )
    assert done.get("ChecksumType") == "COMPOSITE", (
        f"CompleteMultipartUpload returned ChecksumType {done.get('ChecksumType')!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=target_key, ChecksumMode="ENABLED")
    assert (head.get("ChecksumSHA512"), head.get("ChecksumType")) == (composite, "COMPOSITE"), (
        f"HeadObject reported ({head.get('ChecksumSHA512')!r}, {head.get('ChecksumType')!r}), "
        f"expected ({composite!r}, 'COMPOSITE')"
    )
    assert head.get("ChecksumCRC64NVME") is None, (
        f"the SHA512 object also reported ChecksumCRC64NVME {head.get('ChecksumCRC64NVME')!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=target_key, ObjectAttributes=["ObjectParts", "ObjectSize"]
    )
    listed = {
        p["PartNumber"]: (p.get("Size"), p.get("ChecksumSHA512"))
        for p in attrs.get("ObjectParts", {}).get("Parts", [])
    }
    expected_parts = {
        n: (last - first + 1, _b64_sha512(data[first:last + 1]))
        for n, (first, last) in enumerate(ranges, start=1)
    }
    assert listed == expected_parts, (
        f"GetObjectAttributes listed parts {listed!r}, expected {expected_parts!r}"
    )
    assert attrs.get("ObjectSize") == len(data), (
        f"GetObjectAttributes ObjectSize {attrs.get('ObjectSize')!r}, expected {len(data)}"
    )

    body = s3.get_object(Bucket=bucket, Key=target_key)["Body"].read()
    assert body == data, (
        f"the completed object is {len(body)} bytes (sha256 {hashlib.sha256(body).hexdigest()}), "
        f"expected the {len(data)}-byte source"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
