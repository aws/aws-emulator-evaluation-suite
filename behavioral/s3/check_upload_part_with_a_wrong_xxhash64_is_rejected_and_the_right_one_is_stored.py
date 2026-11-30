"""upload-part-with-a-wrong-xxhash64-is-rejected-and-the-right-one-is-stored."""

from __future__ import annotations

import base64
import random
import struct

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-with-a-wrong-xxhash64-is-rejected-and-the-right-one-is-stored"
GROUP = "checksums"
SERVICES = ["s3"]

_MASK = (1 << 64) - 1
_P1 = 11400714785074694791
_P2 = 14029467366897019727
_P3 = 1609587929392839161
_P4 = 9650029242287828579
_P5 = 2870177450012600261


def _rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & _MASK


def _round(acc: int, lane: int) -> int:
    return (_rotl((acc + lane * _P2) & _MASK, 31) * _P1) & _MASK


def _xxh64(data: bytes) -> int:
    """XXH64 with seed 0, computed locally from the bytes."""
    n, i = len(data), 0
    if n >= 32:
        v1, v2, v3, v4 = (_P1 + _P2) & _MASK, _P2, 0, (-_P1) & _MASK
        stripes = n // 32
        lanes = struct.unpack_from(f"<{stripes * 4}Q", data)
        for j in range(0, len(lanes), 4):
            v1 = _round(v1, lanes[j])
            v2 = _round(v2, lanes[j + 1])
            v3 = _round(v3, lanes[j + 2])
            v4 = _round(v4, lanes[j + 3])
        i = stripes * 32
        h = (_rotl(v1, 1) + _rotl(v2, 7) + _rotl(v3, 12) + _rotl(v4, 18)) & _MASK
        for v in (v1, v2, v3, v4):
            h = ((h ^ _round(0, v)) * _P1 + _P4) & _MASK
    else:
        h = _P5
    h = (h + n) & _MASK
    while i + 8 <= n:
        h = (_rotl(h ^ _round(0, struct.unpack_from("<Q", data, i)[0]), 27) * _P1 + _P4) & _MASK
        i += 8
    if i + 4 <= n:
        h = (_rotl(h ^ ((struct.unpack_from("<I", data, i)[0] * _P1) & _MASK), 23) * _P2 + _P3) & _MASK
        i += 4
    while i < n:
        h = (_rotl(h ^ ((data[i] * _P5) & _MASK), 11) * _P1) & _MASK
        i += 1
    h ^= h >> 33
    h = (h * _P2) & _MASK
    h ^= h >> 29
    h = (h * _P3) & _MASK
    h ^= h >> 32
    return h


def _digest(data: bytes) -> bytes:
    return _xxh64(data).to_bytes(8, "big")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _gone(fn, *codes: str):
    """Run ``fn`` as teardown; only the named not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refused(fn):
    """(code, message, status) of the error ``fn`` raises; an acceptance fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"S3 accepted a part whose XXHASH64 does not match its bytes: {out!r}")


def _listed(s3, bucket: str, key: str, upload_id: str) -> dict:
    parts = {}
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id):
        for p in page.get("Parts", []):
            parts[p["PartNumber"]] = p.get("ChecksumXXHASH64")
    return parts


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPart refuses an XXHASH64 that does not match the part's bytes and stores no part, then
    stores the matching value, which ListParts, the composite object checksum and HeadObject report.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-xxh-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger/segment.bin"
    started = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="XXHASH64")
    upload_id = started["UploadId"]
    ctx.on_cleanup(
        _gone(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload")
    )
    assert started.get("ChecksumAlgorithm") == "XXHASH64", (
        f"CreateMultipartUpload ChecksumAlgorithm {started.get('ChecksumAlgorithm')!r}, expected 'XXHASH64'"
    )

    rng = random.Random(CHECK)
    first = rng.randbytes(5 * 1024 * 1024)
    second = rng.randbytes(1531)
    d1, d2 = _digest(first), _digest(second)

    def put(number: int, body: bytes, checksum: str):
        return s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="XXHASH64", ChecksumXXHASH64=checksum,
        )

    one = put(1, first, _b64(d1))
    assert one.get("ChecksumXXHASH64") == _b64(d1), (
        f"part 1 ChecksumXXHASH64 {one.get('ChecksumXXHASH64')!r}, expected {_b64(d1)!r}"
    )

    # Part 1's well-formed digest sent with part 2's bytes: only the value is wrong.
    got = _refused(lambda: put(2, second, _b64(d1)))
    want = ("BadDigest", "The XXHASH64 you specified did not match the calculated checksum.", 400)
    assert got == want, f"UploadPart with a mismatched XXHASH64: expected {want!r}, got {got!r}"
    listed = _listed(s3, bucket, key, upload_id)
    assert listed == {1: _b64(d1)}, f"after the refusal ListParts holds {listed!r}, expected only part 1"

    two = put(2, second, _b64(d2))
    assert two.get("ChecksumXXHASH64") == _b64(d2), (
        f"part 2 ChecksumXXHASH64 {two.get('ChecksumXXHASH64')!r}, expected {_b64(d2)!r}"
    )
    listed = _listed(s3, bucket, key, upload_id)
    assert listed == {1: _b64(d1), 2: _b64(d2)}, f"ListParts checksums {listed!r}, expected both parts"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": one["ETag"], "ChecksumXXHASH64": _b64(d1)},
            {"PartNumber": 2, "ETag": two["ETag"], "ChecksumXXHASH64": _b64(d2)},
        ]},
    )
    composite = f"{_b64(_digest(d1 + d2))}-2"
    seen = (done.get("ChecksumXXHASH64"), done.get("ChecksumType"))
    assert seen == (composite, "COMPOSITE"), f"CompleteMultipartUpload checksum {seen!r}, expected {(composite, 'COMPOSITE')!r}"

    head = s3.head_object(Bucket=bucket, Key=key, PartNumber=2, ChecksumMode="ENABLED")
    seen = (head.get("ChecksumXXHASH64"), head.get("PartsCount"), head["ContentLength"])
    assert seen == (_b64(d2), 2, len(second)), (
        f"HeadObject part 2 (checksum, parts, length) {seen!r}, expected {(_b64(d2), 2, len(second))!r}"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == first + second, f"object reads {len(data)} bytes, expected the {len(first) + len(second)} uploaded"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
