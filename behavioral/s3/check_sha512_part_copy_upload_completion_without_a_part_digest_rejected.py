"""sha512-part-copy-upload-completion-without-a-part-digest-rejected."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sha512-part-copy-upload-completion-without-a-part-digest-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_LEAD = 5 * 1024 * 1024
_REST = 12_289


def _sha512_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _payload() -> bytes:
    buf = bytearray()
    n = 0
    while len(buf) < _LEAD + _REST:
        buf += hashlib.md5(f"telemetry-frame/{n}".encode()).digest()
        n += 1
    return bytes(buf[: _LEAD + _REST])


def _quiet_if_gone(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _refused(fn) -> tuple:
    """(status, code, message) of the refusal; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"the completion missing a part digest was accepted: {answer!r}")


def _head_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Completing a SHA512 upload of copied parts without part 2's ChecksumSHA512 is refused with
    400 InvalidRequest and creates nothing; naming every copied part's digest completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pcnodig-").lower()
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_quiet_if_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    origin = "raw/telemetry.bin"
    blob = _payload()
    s3.put_object(Bucket=bucket, Key=origin, Body=blob)
    ctx.on_cleanup(_quiet_if_gone(lambda: s3.delete_object(Bucket=bucket, Key=origin),
                                  "NoSuchKey"))

    merged = "merged/telemetry.bin"
    uid = s3.create_multipart_upload(Bucket=bucket, Key=merged, ChecksumAlgorithm="SHA512")[
        "UploadId"]
    ctx.on_cleanup(_quiet_if_gone(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=merged, UploadId=uid), "NoSuchUpload"
    ))
    ctx.on_cleanup(_quiet_if_gone(lambda: s3.delete_object(Bucket=bucket, Key=merged),
                                  "NoSuchKey"))
    assert isinstance(uid, str) and 0 < len(uid.encode()) <= 1024, (
        f"CreateMultipartUpload gave UploadId of type {type(uid).__name__} "
        f"(length {len(uid) if isinstance(uid, str) else 'n/a'}); a 1-1024 byte string was expected"
    )

    windows = [(0, _LEAD - 1), (_LEAD, len(blob) - 1)]
    copied = []
    for num, (start, end) in enumerate(windows, start=1):
        res = s3.upload_part_copy(
            Bucket=bucket, Key=merged, UploadId=uid, PartNumber=num,
            CopySource={"Bucket": bucket, "Key": origin}, CopySourceRange=f"bytes={start}-{end}",
        )["CopyPartResult"]
        digest = _sha512_b64(blob[start:end + 1])
        assert res.get("ChecksumSHA512") == digest, (
            f"copied part {num} carried ChecksumSHA512 {res.get('ChecksumSHA512')!r}, "
            f"expected {digest!r}"
        )
        part_etag = res.get("ETag")
        assert isinstance(part_etag, str) and re.fullmatch(r'"[0-9a-f]{32}"', part_etag), (
            f"copied part {num} carried ETag {part_etag!r}; expected 32 lowercase hex digits "
            "in double quotes"
        )
        copied.append({"PartNumber": num, "ETag": part_etag, "ChecksumSHA512": digest})

    # Break exactly one thing: part 2 is named by its ETag alone.
    short = [copied[0], {"PartNumber": 2, "ETag": copied[1]["ETag"]}]
    got = _refused(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=merged, UploadId=uid, MultipartUpload={"Parts": short}
    ))
    want = (400, "InvalidRequest",
            "The upload was created using a sha512 checksum. The complete request must include "
            "the checksum for each part. It was missing for part 2 in the request.")
    assert got == want, f"the completion without part 2's digest drew {got!r}, expected {want!r}"

    status = _head_status(s3, bucket, merged)
    assert status == 404, f"after the refusal HeadObject on the merged key answered {status!r}"
    open_parts = s3.list_parts(Bucket=bucket, Key=merged, UploadId=uid).get("Parts", [])
    assert sorted(p["PartNumber"] for p in open_parts) == [1, 2], (
        f"after the refusal the upload lists parts {[p['PartNumber'] for p in open_parts]!r}"
    )

    # Positive control: the same upload completes once part 2 names its digest.
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=merged, UploadId=uid, MultipartUpload={"Parts": copied}
    )
    assert done["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the full completion answered {done['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    out = s3.get_object(Bucket=bucket, Key=merged)["Body"].read()
    assert out == blob, f"the merged object is {len(out)} bytes, expected {len(blob)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
