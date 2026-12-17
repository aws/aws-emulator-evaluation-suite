"""upload-part-xxhash128-part-digests-are-stored-and-compose-the-object-checksum."""

from __future__ import annotations

import base64
import hashlib

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-xxhash128-part-digests-are-stored-and-compose-the-object-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "exports/batch-0001.bin"


def _xxh128(data: bytes) -> bytes:
    """The 16-byte XXH3-128 (seed 0) digest of ``data``."""
    hasher = checksums.XXHash.new_xxhash3_128()
    hasher.update(data)
    return hasher.finalize()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _payload(label: str, size: int) -> bytes:
    """``size`` deterministic bytes derived from ``label``."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:size])


def _undo(fn, *gone_codes: str):
    """Cleanup calling ``fn``; any error but the named not-found codes propagates."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _part_digests(s3, bucket: str, upload_id: str) -> dict:
    seen = {}
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=_KEY, UploadId=upload_id):
        for part in page.get("Parts", []):
            seen[part["PartNumber"]] = part.get("ChecksumXXHASH128")
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPart under an XXHASH128 multipart upload returns and stores each part's XXH3-128 digest,
    which ListParts and GetObjectAttributes report and which compose the object's composite checksum.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mx128-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_undo(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    mpu = s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="XXHASH128")
    upload_id = mpu["UploadId"]
    ctx.on_cleanup(
        _undo(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id), "NoSuchUpload")
    )
    assert mpu.get("ChecksumAlgorithm") == "XXHASH128", (
        f"CreateMultipartUpload reports ChecksumAlgorithm {mpu.get('ChecksumAlgorithm')!r}, expected 'XXHASH128'"
    )

    bodies = {1: _payload("head", 5 * 1024 * 1024), 2: _payload("tail", 2049)}
    digests = {n: _xxh128(b) for n, b in bodies.items()}
    etags = {}
    for number, body in bodies.items():
        out = s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="XXHASH128",
        )
        etags[number] = out["ETag"]
        assert out.get("ChecksumXXHASH128") == _b64(digests[number]), (
            f"UploadPart {number} returned ChecksumXXHASH128 {out.get('ChecksumXXHASH128')!r}, "
            f"expected {_b64(digests[number])!r}"
        )

    listed = _part_digests(s3, bucket, upload_id)
    want_listed = {n: _b64(d) for n, d in digests.items()}
    assert listed == want_listed, f"ListParts digests {listed!r}, expected {want_listed!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": n, "ETag": etags[n], "ChecksumXXHASH128": _b64(digests[n])} for n in (1, 2)
        ]},
    )
    composite = f"{_b64(_xxh128(digests[1] + digests[2]))}-2"
    got = (done.get("ChecksumXXHASH128"), done.get("ChecksumType"))
    assert got == (composite, "COMPOSITE"), (
        f"CompleteMultipartUpload checksum {got!r}, expected {(composite, 'COMPOSITE')!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=_KEY, ObjectAttributes=["Checksum", "ObjectParts", "ObjectSize"]
    )
    parts = {p["PartNumber"]: p.get("ChecksumXXHASH128") for p in attrs["ObjectParts"].get("Parts", [])}
    summary = (
        attrs["Checksum"].get("ChecksumXXHASH128"),
        attrs["ObjectParts"].get("TotalPartsCount"),
        parts,
        attrs["ObjectSize"],
    )
    want = (composite.split("-")[0], 2, want_listed, len(bodies[1]) + len(bodies[2]))
    assert summary == want, f"GetObjectAttributes (checksum, parts, part digests, size) {summary!r}, expected {want!r}"

    data = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert data == bodies[1] + bodies[2], f"the object reads back {len(data)} bytes that differ from the parts"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
