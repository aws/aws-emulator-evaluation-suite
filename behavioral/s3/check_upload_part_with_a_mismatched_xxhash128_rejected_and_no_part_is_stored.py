"""upload-part-with-a-mismatched-xxhash128-rejected-and-no-part-is-stored."""

from __future__ import annotations

import base64

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-with-a-mismatched-xxhash128-rejected-and-no-part-is-stored"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "uploads/sensor-dump.raw"


def _digest_b64(data: bytes) -> str:
    """Base64 of the XXH3-128 (seed 0) digest of ``data``."""
    hasher = checksums.XXHash.new_xxhash3_128()
    hasher.update(data)
    return base64.b64encode(hasher.finalize()).decode()


def _guarded(fn, *gone_codes: str):
    """Cleanup calling ``fn``; any error but the named not-found codes propagates."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _rejection(fn):
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"UploadPart stored a part whose XXHASH128 does not match its bytes: {out!r}")


def _stored_parts(s3, bucket: str, upload_id: str) -> dict:
    found = {}
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=_KEY, UploadId=upload_id):
        for part in page.get("Parts", []):
            found[part["PartNumber"]] = (part.get("ChecksumXXHASH128"), part["Size"])
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPart refuses a part whose XXHASH128 header does not match its bytes with BadDigest and
    stores nothing under that number; the same part with its own digest is then stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bx128-")
    cfg = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**cfg)
    ctx.on_cleanup(_guarded(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="XXHASH128")["UploadId"]
    ctx.on_cleanup(
        _guarded(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id), "NoSuchUpload")
    )

    chunk = bytes(range(256)) * 12
    altered = chunk[:-1] + b"\x00"

    def send(digest: str):
        return s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=3, Body=chunk,
            ChecksumAlgorithm="XXHASH128", ChecksumXXHASH128=digest,
        )

    got = _rejection(lambda: send(_digest_b64(altered)))
    want = ("BadDigest", "The XXHASH128 you specified did not match the calculated checksum.", 400)
    assert got == want, f"UploadPart with a mismatched XXHASH128: expected {want!r}, got {got!r}"
    stored = _stored_parts(s3, bucket, upload_id)
    assert stored == {}, f"after the refused part ListParts holds {stored!r}, expected no parts"

    accepted = send(_digest_b64(chunk))
    assert accepted.get("ChecksumXXHASH128") == _digest_b64(chunk), (
        f"UploadPart with the matching digest returned {accepted.get('ChecksumXXHASH128')!r}, "
        f"expected {_digest_b64(chunk)!r}"
    )
    stored = _stored_parts(s3, bucket, upload_id)
    assert stored == {3: (_digest_b64(chunk), len(chunk))}, (
        f"ListParts after the matching part holds {stored!r}, expected part 3 with its digest and size"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
