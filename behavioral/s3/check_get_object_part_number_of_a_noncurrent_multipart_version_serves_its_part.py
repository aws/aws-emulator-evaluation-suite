"""get-object-part-number-of-a-noncurrent-multipart-version-serves-its-part."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-part-number-of-a-noncurrent-multipart-version-serves-its-part"
GROUP = "multipart-ranges"
SERVICES = ["s3"]

_KEY = "archive/telemetry-batch.bin"
_LEAD = 5 * 1024 * 1024  # the smallest size a part other than the last may have


def _crc32c_table() -> list[int]:
    """The 256-entry lookup table of the reflected Castagnoli polynomial 0x82F63B78."""
    table = []
    for n in range(256):
        crc = n
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        table.append(crc)
    return table


_CRC32C = _crc32c_table()


def _crc32c_b64(data: bytes) -> str:
    """Base64 of the big-endian CRC32C of ``data``, table-driven so a 5 MiB part stays quick."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode()


def _opaque_id(value, what: str) -> str:
    """Assert an S3 version or upload id is opaque text: non-empty, not 'null', no whitespace, <= 1024 bytes."""
    assert isinstance(value, str) and value and value != "null", f"{what} was {value!r}"
    assert len(value.encode()) <= 1024 and not any(c.isspace() for c in value), (
        f"{what} is not an opaque token: {len(value)} characters"
    )
    return value


def _empty_and_drop(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_versioning(s3, bucket: str) -> None:
    """Write a probe key until it is given a real VersionId: enabling versioning takes effect late."""
    delay = 1.0
    for _ in range(10):
        vid = s3.put_object(Bucket=bucket, Key="probe/versioning", Body=b"probe").get("VersionId")
        if vid and vid != "null":
            return
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("ten probe writes after enabling versioning were all given VersionId 'null'")


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of a refused call; an answer raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(
        f"expected a refusal, got {answer['ResponseMetadata']['HTTPStatusCode']} "
        f"ContentRange={answer.get('ContentRange')!r} PartsCount={answer.get('PartsCount')!r}"
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetObject with VersionId and PartNumber serves each part of a noncurrent multipart version,
    with its Content-Range, PartsCount and part CRC32C, while the single-part current one refuses part 2.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pnver-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    _await_versioning(s3, bucket)

    lead = (b"0123456789abcdef" * (_LEAD // 16))[:_LEAD]
    tail = b"closing frame: sensors 1-48 reported, 0 gaps\n"
    upload_id = _opaque_id(
        s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="CRC32C").get("UploadId"),
        "CreateMultipartUpload UploadId",
    )
    parts = []
    for number, body in ((1, lead), (2, tail)):
        sent = s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number,
                              Body=body, ChecksumAlgorithm="CRC32C")
        parts.append({"PartNumber": number, "ETag": sent["ETag"], "ChecksumCRC32C": sent["ChecksumCRC32C"]})
    for index, body in enumerate((lead, tail)):
        assert parts[index]["ChecksumCRC32C"] == _crc32c_b64(body), (
            f"UploadPart {index + 1} reported ChecksumCRC32C {parts[index]['ChecksumCRC32C']!r}, "
            f"expected {_crc32c_b64(body)!r}"
        )
    built = _opaque_id(
        s3.complete_multipart_upload(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts},
        ).get("VersionId"),
        "the completed upload's VersionId",
    )

    newer = _opaque_id(
        s3.put_object(Bucket=bucket, Key=_KEY, Body=b"superseding single-part body\n").get("VersionId"),
        "the overwrite's VersionId",
    )
    assert newer != built, "the overwrite reported the same VersionId as the upload"

    total = _LEAD + len(tail)
    first = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=built, PartNumber=1, ChecksumMode="ENABLED")
    assert first["Body"].read() == lead, "part 1 of the noncurrent version read back other bytes"
    assert first.get("VersionId") == built, "the part 1 read named another version than the upload built"
    assert first.get("PartsCount") == 2, f"the part 1 read reported PartsCount {first.get('PartsCount')!r}"
    assert first.get("ContentRange") == f"bytes 0-{_LEAD - 1}/{total}", (
        f"part 1 came with ContentRange {first.get('ContentRange')!r}"
    )
    assert first.get("ChecksumCRC32C") == _crc32c_b64(lead), (
        f"part 1 came with ChecksumCRC32C {first.get('ChecksumCRC32C')!r}, expected {_crc32c_b64(lead)!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=built, PartNumber=2, ChecksumMode="ENABLED")
    assert got["Body"].read() == tail, "part 2 of the noncurrent version read back other bytes"
    assert got.get("VersionId") == built, "the part 2 read named another version than the upload built"
    assert got.get("PartsCount") == 2, f"the part read reported PartsCount {got.get('PartsCount')!r}"
    assert got.get("ContentRange") == f"bytes {_LEAD}-{total - 1}/{total}", (
        f"part 2 came with ContentRange {got.get('ContentRange')!r}"
    )
    assert got.get("ChecksumCRC32C") == _crc32c_b64(tail), (
        f"part 2 came with ChecksumCRC32C {got.get('ChecksumCRC32C')!r}, expected {_crc32c_b64(tail)!r}"
    )

    status, code, message = _refusal(
        lambda: s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=2)
    )
    assert (status, code) == (416, "InvalidPartNumber"), (
        f"PartNumber 2 of the single-part current version answered {status} {code!r}"
    )
    assert message == "The requested partnumber is not satisfiable", f"the refusal message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
