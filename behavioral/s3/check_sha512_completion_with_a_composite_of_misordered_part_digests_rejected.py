"""sha512-completion-with-a-composite-of-misordered-part-digests-rejected."""
from __future__ import annotations

import base64
import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sha512-completion-with-a-composite-of-misordered-part-digests-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_PART_ONE = 5 * 1024 * 1024
_PART_TWO = 9_973


def _digest(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _chunk(label: str, size: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < size:
        out += hashlib.sha256(f"{label}#{i}".encode()).digest()
        i += 1
    return bytes(out[:size])


def _ignore_missing(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _refusal_of(fn) -> tuple:
    """(status, code, message) of the refused call; an accepted call raises AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"the completion with a misordered composite was accepted: {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SHA512 upload completed with a whole-object SHA-512 built from its part digests in reverse
    order is refused with 400 BadDigest and creates nothing; the in-order composite completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s512ord-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "bundles/release.tar"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="SHA512")[
        "UploadId"]
    ctx.on_cleanup(_ignore_missing(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload), "NoSuchUpload"
    ))
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert isinstance(upload, str) and 0 < len(upload.encode()) <= 1024, (
        f"the SHA512 upload's UploadId is a {type(upload).__name__} of length "
        f"{len(upload) if isinstance(upload, str) else 'n/a'}, expected a 1-1024 byte string"
    )

    bodies = [_chunk("release-a", _PART_ONE), _chunk("release-b", _PART_TWO)]
    parts, raw = [], []
    for number, body in enumerate(bodies, start=1):
        d = _digest(body)
        sent = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload, PartNumber=number, Body=body,
            ChecksumSHA512=_b64(d),
        )
        assert sent.get("ChecksumSHA512") == _b64(d), (
            f"UploadPart {number} echoed ChecksumSHA512 {sent.get('ChecksumSHA512')!r}"
        )
        sent_etag = sent.get("ETag")
        assert isinstance(sent_etag, str) and re.fullmatch(r'"[0-9a-f]{32}"', sent_etag), (
            f"UploadPart {number} answered ETag {sent_etag!r}, expected a double-quoted "
            "32-character lowercase hex string"
        )
        parts.append({"PartNumber": number, "ETag": sent_etag, "ChecksumSHA512": _b64(d)})
        raw.append(d)

    in_order = f"{_b64(_digest(raw[0] + raw[1]))}-2"
    reversed_order = f"{_b64(_digest(raw[1] + raw[0]))}-2"
    assert in_order != reversed_order, "the two composites coincide"

    # Break exactly one thing: the whole-object value hashes the part digests in reverse order.
    got = _refusal_of(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload, MultipartUpload={"Parts": parts},
        ChecksumSHA512=reversed_order,
    ))
    want = (400, "BadDigest", "The sha512 you specified did not match the calculated checksum.")
    assert got == want, f"the misordered composite drew {got!r}, expected {want!r}"

    try:
        s3.head_object(Bucket=bucket, Key=key)
        present = True
    except ClientError as exc:
        present = exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404
    assert not present, "the refused completion left an object at the key"
    numbers = [p["PartNumber"] for p in
               s3.list_parts(Bucket=bucket, Key=key, UploadId=upload).get("Parts", [])]
    assert numbers == [1, 2], f"after the refusal ListParts shows parts {numbers!r}"

    # Positive control: the in-order composite completes the same upload.
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload, MultipartUpload={"Parts": parts},
        ChecksumSHA512=in_order,
    )
    assert (done.get("ChecksumSHA512"), done.get("ChecksumType")) == (in_order, "COMPOSITE"), (
        f"the completion returned ({done.get('ChecksumSHA512')!r}, {done.get('ChecksumType')!r}), "
        f"expected ({in_order!r}, 'COMPOSITE')"
    )
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == bodies[0] + bodies[1], (
        f"the completed object is {len(data)} bytes, expected {len(bodies[0]) + len(bodies[1])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
