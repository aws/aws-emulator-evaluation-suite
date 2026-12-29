"""append-to-multipart-object-at-first-part-end-rejected."""

from __future__ import annotations

import base64
import hashlib
import re
import zlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "append-to-multipart-object-at-first-part-end-rejected"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# A directory bucket is pinned to one Availability Zone by its zone id, which is fixed per
# Region and offers S3 Express One Zone only in some zones; these are zones that offer it.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az1",
}

_PART_SIZE = 5 * 1024 * 1024  # every part but the last is at least 5 MiB


def _plain_s3(ctx):
    """S3 for bucket-level calls on a directory bucket, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _empty_and_delete(s3, bucket):
    """Remove every object and open upload in ``bucket``, then the bucket; raises on any other error."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for upload in page.get("Uploads") or []:
                try:
                    s3.abort_multipart_upload(
                        Bucket=bucket, Key=upload["Key"], UploadId=upload["UploadId"]
                    )
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NoSuchUpload":
                        raise
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_upload(s3, bucket, key, upload_id):
    """Abort one multipart upload; an upload already completed or aborted is gone."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _body(s3, bucket, key):
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object built by a two-part multipart upload takes an append only at its full size: an
    append at the first part's end is refused with InvalidWriteOffset and leaves the object as it
    was, and one at the full size lands after both parts.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-append.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone zone id is listed for Region {ctx.region!r}"
    s3 = ctx.client("s3")
    plain = _plain_s3(ctx)
    bucket = f"{ctx.unique_name('sim2real-mpa-').lower()}--{zone}--x-s3"
    plain.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))

    key = "segments/joined.log"
    first = (b"first-part-" * (_PART_SIZE // 11 + 1))[:_PART_SIZE]
    second = b"second-part-tail\n" * 64
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32")[
        "UploadId"
    ]
    ctx.on_cleanup(lambda u=upload_id: _abort_upload(s3, bucket, key, u))
    assert isinstance(upload_id, str) and re.fullmatch(r"\S+", upload_id), (
        f"CreateMultipartUpload returned an UploadId of {len(upload_id or '')} characters, expected a non-empty token"
    )
    parts = []
    for number, chunk in ((1, first), (2, second)):
        resp = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=chunk,
            ChecksumAlgorithm="CRC32",
        )
        etag = resp.get("ETag")
        assert isinstance(etag, str) and re.fullmatch(r'"[^"\s]+"', etag), (
            f"part {number} returned ETag {etag!r}, expected a double-quoted token"
        )
        crc = resp.get("ChecksumCRC32")
        want_crc = base64.b64encode(zlib.crc32(chunk).to_bytes(4, "big")).decode()
        assert isinstance(crc, str) and re.fullmatch(r"[A-Za-z0-9+/]{6}==", crc) and crc == want_crc, (
            f"part {number} returned ChecksumCRC32 {crc!r}, expected {want_crc!r}, the CRC32 of its bytes"
        )
        parts.append({"PartNumber": number, "ETag": etag, "ChecksumCRC32": crc})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )
    joined = first + second
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(joined), (
        f"the completed object is {head['ContentLength']!r} bytes, expected {len(joined)}"
    )

    # The first part's end is a real offset inside the object, not its size.
    got = _refusal(
        lambda: s3.put_object(Bucket=bucket, Key=key, Body=b"stale\n", WriteOffsetBytes=len(first))
    )
    assert got == (
        "InvalidWriteOffset",
        "The write offset value that you specified does not match the current object size.",
    ), f"an append at the first part's end ({len(first)} of {len(joined)} bytes) gave {got!r}"
    after_refusal = _body(s3, bucket, key)
    assert hashlib.sha256(after_refusal).digest() == hashlib.sha256(joined).digest(), (
        f"the refused append changed the object: {len(after_refusal)} bytes, expected {len(joined)}"
    )

    tail = b"appended-after-both-parts\n"
    appended = s3.put_object(Bucket=bucket, Key=key, Body=tail, WriteOffsetBytes=len(joined))
    expected = joined + tail
    assert appended.get("Size") == len(expected), (
        f"the append reported Size {appended.get('Size')!r}, expected {len(expected)}"
    )
    final = _body(s3, bucket, key)
    assert len(final) == len(expected), f"the appended object is {len(final)} bytes, expected {len(expected)}"
    assert final[: len(first)] == first, "the first part's bytes changed after the append"
    assert final[len(first) : len(joined)] == second, "the second part's bytes changed after the append"
    assert final[len(joined) :] == tail, f"the bytes after both parts are {final[len(joined):]!r}, expected {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
