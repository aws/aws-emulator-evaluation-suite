"""get-part-checksum-returned-only-when-the-range-covers-the-whole-part."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-checksum-returned-only-when-the-range-covers-the-whole-part"
GROUP = "checksums"
SERVICES = ["s3"]


def _castagnoli_table() -> list[int]:
    table = []
    for byte in range(256):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ 0x82F63B78 if value & 1 else value >> 1
        table.append(value)
    return table


_TABLE = _castagnoli_table()


def _crc32c_b64(data: bytes) -> str:
    """Base64 of the big-endian CRC32C (Castagnoli) of ``data``, as S3 reports it."""
    crc = 0xFFFFFFFF
    for b in data:
        crc = _TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode()


def _clear_bucket(s3, bucket: str) -> None:
    """Abort uploads and delete keys before the bucket; only NoSuchBucket is swallowed."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _checksums(resp) -> dict:
    return {k: v for k, v in resp.items() if k.startswith("Checksum") and k != "ChecksumType"}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With ChecksumMode ENABLED, GetPart returns the part's stored CRC32C for the whole part or a
    range spanning it, and no checksum for a range covering only some of its bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpcksum-")
    where = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "telemetry/batch-07.jsonl"
    data = b"".join(b'{"sensor": %d, "reading": %d}\n' % (n, n * n % 97) for n in range(40))
    expected = _crc32c_b64(data)
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C")["UploadId"]
    sent = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=data,
                          ChecksumAlgorithm="CRC32C")
    assert sent.get("ChecksumCRC32C") == expected, (
        f"UploadPart reported ChecksumCRC32C {sent.get('ChecksumCRC32C')!r}, expected {expected!r}"
    )
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={
        "Parts": [{"PartNumber": 1, "ETag": sent["ETag"], "ChecksumCRC32C": expected}]})

    full = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, ChecksumMode="ENABLED")
    assert full["Body"].read() == data, "the whole part read back different bytes"
    assert _checksums(full) == {"ChecksumCRC32C": expected}, (
        f"the whole-part read reported checksums {_checksums(full)!r}, expected CRC32C {expected!r}"
    )

    partial = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Range="bytes=0-29", ChecksumMode="ENABLED")
    assert partial["Body"].read() == data[:30], "the 30-byte range read back different bytes"
    assert partial.get("ContentRange") == f"bytes 0-29/{len(data)}", (
        f"the partial range came with ContentRange {partial.get('ContentRange')!r}"
    )
    assert _checksums(partial) == {}, (
        f"a range covering 30 of {len(data)} bytes reported checksums {_checksums(partial)!r}"
    )

    # Ranges that reach the part's last byte but skip its first ones are still partial reads.
    last = len(data) - 1
    for header, first in (("bytes=10-", 10), ("bytes=-10", len(data) - 10)):
        tail = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                           Range=header, ChecksumMode="ENABLED")
        assert tail["Body"].read() == data[first:], f"Range {header!r} read back different bytes"
        assert tail.get("ContentRange") == f"bytes {first}-{last}/{len(data)}", (
            f"Range {header!r} came with ContentRange {tail.get('ContentRange')!r}"
        )
        assert _checksums(tail) == {}, (
            f"Range {header!r}, ending at the part's last byte, reported checksums {_checksums(tail)!r}"
        )

    exact = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                        Range=f"bytes=0-{last}", ChecksumMode="ENABLED")
    assert exact["Body"].read() == data, f"Range bytes=0-{last} did not return the whole part"
    assert exact.get("ContentRange") == f"bytes 0-{last}/{len(data)}", (
        f"Range bytes=0-{last} came with ContentRange {exact.get('ContentRange')!r}"
    )
    assert _checksums(exact) == {"ChecksumCRC32C": expected}, (
        f"Range bytes=0-{last}, naming every byte of the part, reported checksums "
        f"{_checksums(exact)!r}, expected CRC32C {expected!r}"
    )

    spanning = s3.get_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                           Range=f"bytes=-{len(data) + 64}", ChecksumMode="ENABLED")
    assert spanning["Body"].read() == data, "a suffix wider than the part did not return the whole part"
    assert spanning.get("ContentRange") == f"bytes 0-{len(data) - 1}/{len(data)}", (
        f"the spanning suffix came with ContentRange {spanning.get('ContentRange')!r}"
    )
    assert _checksums(spanning) == {"ChecksumCRC32C": expected}, (
        f"a range spanning the whole part reported checksums {_checksums(spanning)!r}, "
        f"expected CRC32C {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
