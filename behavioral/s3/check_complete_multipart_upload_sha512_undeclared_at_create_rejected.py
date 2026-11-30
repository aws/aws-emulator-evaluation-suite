"""complete-multipart-upload-sha512-undeclared-at-create-rejected."""

from __future__ import annotations

import base64
import hashlib
import random

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-sha512-undeclared-at-create-rejected"
GROUP = "checksums"
SERVICES = ["s3"]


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
    raise AssertionError(f"S3 completed the upload despite the undeclared SHA512: {out!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload carrying a SHA512 the upload never declared at create is refused
    InvalidRequest and creates no object; the same completion without it then lands the bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    # Only the checksums this check names are sent; none is added on its behalf.
    s3 = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    bucket = ctx.unique_name("sim2real-behav-s512-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "exports/batch.csv"
    started = s3.create_multipart_upload(Bucket=bucket, Key=key)
    upload_id = started["UploadId"]
    ctx.on_cleanup(
        _gone(lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload")
    )
    assert "ChecksumAlgorithm" not in started, (
        f"an upload created without an algorithm reports ChecksumAlgorithm {started.get('ChecksumAlgorithm')!r}"
    )

    body = random.Random(CHECK).randbytes(4096)
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body)
    assert part["ETag"] == f'"{hashlib.md5(body).hexdigest()}"', f"part ETag {part['ETag']!r} is not its MD5"
    parts = {"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]}

    sha512 = base64.b64encode(hashlib.sha512(body).digest()).decode()
    got = _refused(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts, ChecksumSHA512=sha512,
    ))
    want = (
        "InvalidRequest",
        "Checksum Type mismatch occurred, expected checksum Type: null, actual checksum Type: sha512",
        400,
    )
    assert got == want, f"CompleteMultipartUpload with an undeclared SHA512: expected {want!r}, got {got!r}"

    try:
        leaked = s3.head_object(Bucket=bucket, Key=key)
        raise AssertionError(f"the refused completion created an object of {leaked['ContentLength']} bytes")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "404", f"HeadObject after the refused completion: expected '404', got {code!r}"
    listed = [p["PartNumber"] for p in s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])]
    assert listed == [1], f"the upload should still hold part 1 after the refusal, ListParts shows {listed!r}"

    done = s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts)
    expected_etag = f'"{hashlib.md5(hashlib.md5(body).digest()).hexdigest()}-1"'
    assert done["ETag"] == expected_etag, f"completed ETag {done['ETag']!r}, expected {expected_etag!r}"
    assert "ChecksumSHA512" not in done, (
        f"the completion sent without a checksum reports SHA512 {done.get('ChecksumSHA512')!r}"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == body, f"object reads {len(data)} bytes, expected the {len(body)} uploaded"
    stored = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert "ChecksumSHA512" not in stored, (
        f"HeadObject with checksum mode on reports SHA512 {stored.get('ChecksumSHA512')!r} "
        f"(checksum type {stored.get('ChecksumType')!r}) for an object completed without one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
