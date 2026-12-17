"""complete-multipart-upload-with-a-wrong-part-xxhash128-rejected-and-no-object-lands."""

from __future__ import annotations

import base64

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-with-a-wrong-part-xxhash128-rejected-and-no-object-lands"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "assembled/report.tar"


def _xxh3_128(data: bytes) -> str:
    """Base64 of the XXH3-128 (seed 0) digest of ``data``."""
    hasher = checksums.XXHash.new_xxhash3_128()
    hasher.update(data)
    return base64.b64encode(hasher.finalize()).decode()


def _on_exit(fn, *gone_codes: str):
    """Cleanup calling ``fn``; any error but the named not-found codes propagates."""

    def cleanup() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _wipe(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _failure(fn, what: str):
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"S3 accepted {what}: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload refuses a part list whose XXHASH128 for one part differs from the digest
    UploadPart stored, writes no object and keeps the upload open; the stored digests then complete it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-cx128-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_on_exit(lambda: _wipe(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="XXHASH128")["UploadId"]
    ctx.on_cleanup(
        _on_exit(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id), "NoSuchUpload")
    )

    first = b"\x5a" * (5 * 1024 * 1024)
    second = b"trailing segment of the archive\n" * 33
    sent = []
    for number, body in ((1, first), (2, second)):
        out = s3.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="XXHASH128",
        )
        sent.append({"PartNumber": number, "ETag": out["ETag"], "ChecksumXXHASH128": _xxh3_128(body)})

    # Part 2 claims part 1's digest: a well-formed XXHASH128 that is not the one stored for it.
    swapped = [dict(sent[0]), dict(sent[1], ChecksumXXHASH128=sent[0]["ChecksumXXHASH128"])]
    got = _failure(
        lambda: s3.complete_multipart_upload(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": swapped}
        ),
        "a part list whose XXHASH128 for part 2 is part 1's",
    )
    want = (
        "InvalidPart",
        "One or more of the specified parts could not be found.  The part may not have been uploaded, "
        "or the specified entity tag may not match the part's entity tag.",
        400,
    )
    assert got == want, f"CompleteMultipartUpload with a wrong part XXHASH128: expected {want!r}, got {got!r}"

    missing = _failure(lambda: s3.head_object(Bucket=bucket, Key=_KEY), "a HeadObject of an uncompleted key")
    assert missing[0] == "404" and missing[2] == 404, f"HeadObject after the refusal gave {missing!r}, expected 404"
    pending = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    numbers = [p["PartNumber"] for p in pending.get("Parts", [])]
    assert numbers == [1, 2], f"after the refusal the upload lists parts {numbers!r}, expected [1, 2]"

    s3.complete_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": sent})
    head = s3.head_object(Bucket=bucket, Key=_KEY, PartNumber=2, ChecksumMode="ENABLED")
    seen = (head.get("ChecksumXXHASH128"), head.get("PartsCount"), head["ContentLength"])
    want_head = (_xxh3_128(second), 2, len(second))
    assert seen == want_head, f"HeadObject part 2 (digest, parts, length) {seen!r}, expected {want_head!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
