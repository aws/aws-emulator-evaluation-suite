"""part-number-get-of-a-composite-sha256-upload-returns-that-parts-checksum."""

from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "part-number-get-of-a-composite-sha256-upload-returns-that-parts-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024
# A non-final part must be at least 5 MiB; the final one is short and distinct.
_PART_ONE = b"P1-" + b"x" * (5 * _MIB - 3)
_PART_TWO = b"second-and-final-part:" + bytes(range(256))


def _b64(digest: bytes) -> str:
    return base64.b64encode(digest).decode()


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a missing bucket is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GET by PartNumber of a composite SHA-256 multipart object returns that part's bytes and
    the part's own SHA-256, while a full GET reports the checksum of the part digests with "-2".

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-pnck-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    key = "assembled/two-parts.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="SHA256")[
        "UploadId"
    ]
    parts = []
    for number, body in ((1, _PART_ONE), (2, _PART_TWO)):
        up = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumAlgorithm="SHA256",
        )
        want = _b64(hashlib.sha256(body).digest())
        assert up.get("ChecksumSHA256") == want, (
            f"UploadPart {number} stored SHA-256 {up.get('ChecksumSHA256')!r}, expected {want!r}"
        )
        parts.append({"PartNumber": number, "ETag": up["ETag"], "ChecksumSHA256": want})
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": parts}
    )

    composite = _b64(
        hashlib.sha256(hashlib.sha256(_PART_ONE).digest() + hashlib.sha256(_PART_TWO).digest())
        .digest()
    ) + "-2"
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA256") == composite, (
        f"HeadObject reported SHA-256 {head.get('ChecksumSHA256')!r}, expected composite "
        f"{composite!r}"
    )
    assert head.get("ChecksumType") == "COMPOSITE", (
        f"HeadObject reported ChecksumType {head.get('ChecksumType')!r}, expected 'COMPOSITE'"
    )

    full = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    whole = full["Body"].read()
    assert whole == _PART_ONE + _PART_TWO, (
        f"full GET returned {len(whole)} bytes, not the two parts in order"
    )
    assert full.get("ChecksumSHA256") == composite, (
        f"full GET reported SHA-256 {full.get('ChecksumSHA256')!r}, expected composite "
        f"{composite!r}"
    )

    got =s3.get_object(Bucket=bucket, Key=key, PartNumber=2, ChecksumMode="ENABLED")
    body = got["Body"].read()
    total = len(_PART_ONE) + len(_PART_TWO)
    assert body == _PART_TWO, f"GET PartNumber=2 returned {len(body)} bytes, not part two"
    assert got.get("PartsCount") == 2, f"GET PartNumber=2 PartsCount was {got.get('PartsCount')!r}"
    assert got.get("ContentRange") == f"bytes {len(_PART_ONE)}-{total - 1}/{total}", (
        f"GET PartNumber=2 Content-Range was {got.get('ContentRange')!r}"
    )
    part_sum = _b64(hashlib.sha256(_PART_TWO).digest())
    assert got.get("ChecksumSHA256") == part_sum, (
        f"GET PartNumber=2 returned SHA-256 {got.get('ChecksumSHA256')!r}, expected the part's "
        f"own {part_sum!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
