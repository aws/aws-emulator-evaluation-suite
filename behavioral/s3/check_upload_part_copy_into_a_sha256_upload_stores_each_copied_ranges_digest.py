"""upload-part-copy-into-a-sha256-upload-stores-each-copied-ranges-digest."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-into-a-sha256-upload-stores-each-copied-ranges-digest"
GROUP = "checksums"
SERVICES = ["s3"]

_SOURCE_KEY = "staging/raw-capture.bin"
_TARGET_KEY = "published/capture-copy.bin"
_FIRST = 5 * 1024 * 1024  # every part but the last must be at least 5 MiB
_CAPTURE = bytes((i * 13 + (i >> 9)) % 256 for i in range(_FIRST + 700_001))


def _sha_raw(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _undo(fn, *gone: str):
    """A teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy into a SHA256 multipart upload makes S3 hash each copied byte range itself:
    the part reports, lists and completes with that range's SHA-256, composed into the object's.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-copypartsum-")
    ctx.on_cleanup(_undo(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The source carries no SHA-256 of its own, so the part digests can only come from the copy.
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_CAPTURE, ChecksumAlgorithm="CRC32")

    upload = s3.create_multipart_upload(Bucket=bucket, Key=_TARGET_KEY, ChecksumAlgorithm="SHA256")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(_undo(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_TARGET_KEY, UploadId=upload_id),
        "NoSuchUpload",
    ))
    assert upload.get("ChecksumAlgorithm") == "SHA256", (
        f"CreateMultipartUpload answered ChecksumAlgorithm {upload.get('ChecksumAlgorithm')!r}"
    )

    slices = [(0, _FIRST - 1), (_FIRST, len(_CAPTURE) - 1)]
    expected = [_sha_raw(_CAPTURE[lo:hi + 1]) for lo, hi in slices]
    manifest = []
    for number, (lo, hi) in enumerate(slices, 1):
        copied = s3.upload_part_copy(
            Bucket=bucket, Key=_TARGET_KEY, UploadId=upload_id, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": _SOURCE_KEY}, CopySourceRange=f"bytes={lo}-{hi}",
        )["CopyPartResult"]
        assert copied.get("ChecksumSHA256") == _b64(expected[number - 1]), (
            f"part {number} copied bytes {lo}-{hi} and reported ChecksumSHA256 "
            f"{copied.get('ChecksumSHA256')!r}, expected {_b64(expected[number - 1])!r}"
        )
        manifest.append({"PartNumber": number, "ETag": copied["ETag"],
                         "ChecksumSHA256": copied["ChecksumSHA256"]})

    listed = s3.list_parts(Bucket=bucket, Key=_TARGET_KEY, UploadId=upload_id)["Parts"]
    seen = [(p["PartNumber"], p.get("ChecksumSHA256"), p["Size"]) for p in listed]
    want = [(n, _b64(d), hi - lo + 1) for n, ((lo, hi), d) in enumerate(zip(slices, expected), 1)]
    assert seen == want, f"ListParts reported {seen!r}, expected {want!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=_TARGET_KEY, UploadId=upload_id, MultipartUpload={"Parts": manifest}
    )
    composite = f"{_b64(_sha_raw(b''.join(expected)))}-{len(slices)}"
    head = s3.head_object(Bucket=bucket, Key=_TARGET_KEY, ChecksumMode="ENABLED")
    summary = (head.get("ChecksumSHA256"), head.get("ChecksumType"), head.get("ContentLength"))
    assert summary == (composite, "COMPOSITE", len(_CAPTURE)), (
        f"HeadObject reported {summary!r}, expected {(composite, 'COMPOSITE', len(_CAPTURE))!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=_TARGET_KEY)["Body"].read()
    assert hashlib.sha256(body).digest() == hashlib.sha256(_CAPTURE).digest(), (
        f"the assembled object reads {len(body)} bytes that differ from the {len(_CAPTURE)}-byte source"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
