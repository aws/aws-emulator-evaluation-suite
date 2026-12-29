"""md5-part-copy-upload-completion-naming-another-md5-rejected."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "md5-part-copy-upload-completion-naming-another-md5-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_HEAD_SPAN = 5 * 1024 * 1024
_TAIL_SPAN = 41_337


def _b64_md5(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode()


def _archive_bytes() -> bytes:
    out = bytearray()
    i = 0
    while len(out) < _HEAD_SPAN + _TAIL_SPAN:
        out += hashlib.sha1(f"archive-chunk:{i}".encode()).digest()
        i += 1
    return bytes(out[: _HEAD_SPAN + _TAIL_SPAN])


def _gone_ok(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _refusal(fn) -> tuple:
    """(status, code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"the completion naming a foreign MD5 was accepted: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Completing an MD5 multipart upload of copied parts with a part's ChecksumMD5 naming other
    bytes is refused with 400 InvalidPart and creates no object; the copied parts' own MD5s complete.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pcmd5-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    src = "staging/archive.dat"
    data = _archive_bytes()
    s3.put_object(Bucket=bucket, Key=src, Body=data)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=src), "NoSuchKey"))

    dest = "published/archive.dat"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=dest, ChecksumAlgorithm="MD5")["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=dest, UploadId=upload), "NoSuchUpload"
    ))
    # Registered before any completion so an unexpected acceptance still leaves nothing behind.
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=dest), "NoSuchKey"))
    assert isinstance(upload, str) and 0 < len(upload.encode()) <= 1024, (
        f"the MD5 upload was opened with an UploadId of type {type(upload).__name__}, "
        f"length {len(upload) if isinstance(upload, str) else 'n/a'}; expected 1 to 1024 bytes"
    )

    spans = [(0, _HEAD_SPAN - 1), (_HEAD_SPAN, len(data) - 1)]
    parts = []
    for number, (lo, hi) in enumerate(spans, start=1):
        copied = s3.upload_part_copy(
            Bucket=bucket, Key=dest, UploadId=upload, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": src}, CopySourceRange=f"bytes={lo}-{hi}",
        )["CopyPartResult"]
        expected = _b64_md5(data[lo:hi + 1])
        assert copied.get("ChecksumMD5") == expected, (
            f"part {number} came back with ChecksumMD5 {copied.get('ChecksumMD5')!r}, "
            f"expected {expected!r}"
        )
        tag = copied.get("ETag")
        assert isinstance(tag, str) and re.fullmatch(r'"[0-9a-f]{32}"', tag), (
            f"part {number} came back with ETag {tag!r}, not a quoted 32-hex-digit value"
        )
        parts.append({"PartNumber": number, "ETag": tag,
                      "ChecksumMD5": copied["ChecksumMD5"]})

    # Break exactly one thing: part 1 names the MD5 of the second span's bytes.
    foreign = parts[1]["ChecksumMD5"]
    assert foreign != parts[0]["ChecksumMD5"], "the two spans share an MD5"
    tampered = [dict(parts[0], ChecksumMD5=foreign), parts[1]]
    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=dest, UploadId=upload, MultipartUpload={"Parts": tampered}
    ))
    want = (400, "InvalidPart",
            "One or more of the specified parts could not be found.  The part may not have been "
            "uploaded, or the specified entity tag may not match the part's entity tag.")
    assert got == want, f"the foreign-MD5 completion drew {got!r}, expected {want!r}"

    missing = _refusal_or_absent(s3, bucket, dest)
    assert missing == "404", f"after the refused completion HeadObject on the key gave {missing!r}"
    listed = s3.list_parts(Bucket=bucket, Key=dest, UploadId=upload)
    still = {p["PartNumber"]: p.get("ChecksumMD5") for p in listed.get("Parts", [])}
    assert still == {p["PartNumber"]: p["ChecksumMD5"] for p in parts}, (
        f"after the refusal the open upload lists parts {still!r}"
    )

    # Positive control: the parts' own MD5s complete the same upload.
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=dest, UploadId=upload, MultipartUpload={"Parts": parts}
    )
    raw = b"".join(base64.b64decode(p["ChecksumMD5"]) for p in parts)
    composite = f"{_b64_md5(raw)}-{len(parts)}"
    assert (done.get("ChecksumMD5"), done.get("ChecksumType")) == (composite, "COMPOSITE"), (
        f"the completion returned ({done.get('ChecksumMD5')!r}, {done.get('ChecksumType')!r}), "
        f"expected ({composite!r}, 'COMPOSITE')"
    )
    body = s3.get_object(Bucket=bucket, Key=dest)["Body"].read()
    assert body == data, f"the completed object is {len(body)} bytes, expected {len(data)}"


def _refusal_or_absent(s3, bucket: str, key: str) -> str:
    """HeadObject's HTTP status for ``key`` as a string: '404' when absent, '200' when present."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return str(exc.response["ResponseMetadata"]["HTTPStatusCode"])
    return "200"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
