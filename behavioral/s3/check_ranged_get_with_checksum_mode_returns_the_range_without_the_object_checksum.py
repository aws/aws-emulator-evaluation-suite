"""ranged-get-with-checksum-mode-returns-the-range-without-the-object-checksum."""

from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ranged-get-with-checksum-mode-returns-the-range-without-the-object-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

# 64 distinct bytes, so any off-by-one in the served range changes the slice.
_PAYLOAD = bytes(range(32, 96))


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a missing bucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With ChecksumMode enabled, a full GET returns the stored SHA-256 of the bytes, while a
    ranged GET returns exactly the requested bytes and no object checksum.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rgck-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    key = "integrity/sample.bin"

    put = s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD, ChecksumAlgorithm="SHA256")
    want = _b64_sha256(_PAYLOAD)
    assert put.get("ChecksumSHA256") == want, (
        f"PutObject stored SHA-256 {put.get('ChecksumSHA256')!r}, expected {want!r}"
    )

    whole = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    whole_body = whole["Body"].read()
    assert whole_body == _PAYLOAD, f"full GET returned {whole_body!r}"
    assert whole.get("ChecksumSHA256") == want, (
        f"full GET with ChecksumMode returned SHA-256 {whole.get('ChecksumSHA256')!r}, "
        f"expected {want!r}"
    )

    ranged = s3.get_object(Bucket=bucket, Key=key, Range="bytes=10-19", ChecksumMode="ENABLED")
    status = ranged["ResponseMetadata"]["HTTPStatusCode"]
    ranged_body = ranged["Body"].read()
    assert status == 206, f"ranged GET answered HTTP {status}, expected 206"
    assert ranged_body == _PAYLOAD[10:20], (
        f"ranged GET returned {ranged_body!r}, expected {_PAYLOAD[10:20]!r}"
    )
    assert ranged.get("ContentRange") == f"bytes 10-19/{len(_PAYLOAD)}", (
        f"ranged GET Content-Range was {ranged.get('ContentRange')!r}"
    )
    returned = sorted(k for k in ranged if k.startswith("Checksum") and k != "ChecksumType")
    assert returned == [], (
        f"ranged GET with ChecksumMode returned checksum fields {returned!r} "
        f"({[ranged[k] for k in returned]!r}); expected none for a partial body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
