"""upload-part-with-a-wrong-crc32-rejected-and-only-the-matching-part-listed."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-with-a-wrong-crc32-rejected-and-only-the-matching-part-listed"
GROUP = "multipart_checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _crc32_raw(data: bytes) -> bytes:
    return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the refusal ``fn`` draws; a success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"UploadPart with a wrong CRC32 was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_parts(s3, bucket: str, key: str, upload_id: str) -> list[tuple[int, str]]:
    found = []
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id):
        found.extend((p["PartNumber"], p.get("ChecksumCRC32")) for p in page.get("Parts", []))
    return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPart whose x-amz-checksum-crc32 does not match the body is refused with 400 BadDigest
    and leaves its part number empty; the same part with its true CRC32 is stored and completes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpucrc-")
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "simparity-check", "Value": CHECK}]}
    )

    key = "archive/segments.bin"
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32"
    )["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    first = bytes(range(256)) * (5 * _MIB // 256)
    second = b"closing segment of the archive, shorter than the minimum part size"
    first_crc, second_crc = _crc32_raw(first), _crc32_raw(second)
    wrong_crc = _crc32_raw(second + b"!")
    assert wrong_crc != second_crc, "the altered body's CRC32 collided with the real one"

    p1 = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=first,
                        ChecksumAlgorithm="CRC32", ChecksumCRC32=_b64(first_crc))
    assert p1.get("ChecksumCRC32") == _b64(first_crc), (
        f"part 1 echoed ChecksumCRC32={p1.get('ChecksumCRC32')!r}, sent {_b64(first_crc)!r}"
    )

    status, code, message = _refusal(lambda: s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, Body=second,
        ChecksumAlgorithm="CRC32", ChecksumCRC32=_b64(wrong_crc),
    ))
    assert (status, code, message) == (
        400, "BadDigest", "The CRC32 you specified did not match the calculated checksum."
    ), f"a mismatched part CRC32 drew {(status, code, message)!r}"

    held = _listed_parts(s3, bucket, key, upload_id)
    assert held == [(1, _b64(first_crc))], f"after the refused part ListParts showed {held!r}"

    p2 = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, Body=second,
                        ChecksumAlgorithm="CRC32", ChecksumCRC32=_b64(second_crc))
    held = _listed_parts(s3, bucket, key, upload_id)
    assert held == [(1, _b64(first_crc)), (2, _b64(second_crc))], (
        f"after the matching part ListParts showed {held!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": p1["ETag"], "ChecksumCRC32": _b64(first_crc)},
            {"PartNumber": 2, "ETag": p2["ETag"], "ChecksumCRC32": _b64(second_crc)},
        ]},
    )
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    composite = f"{_b64(_crc32_raw(first_crc + second_crc))}-2"
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumCRC32") == composite, (
        f"the object's ChecksumCRC32 was {head.get('ChecksumCRC32')!r}, expected the composite "
        f"{composite!r} over both part checksums"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == first + second, (
        f"the object read back {len(body)} bytes, expected the {len(first + second)} uploaded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
