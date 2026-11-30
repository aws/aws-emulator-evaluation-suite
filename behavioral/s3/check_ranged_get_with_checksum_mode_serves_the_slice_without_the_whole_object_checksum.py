"""ranged-get-with-checksum-mode-serves-the-slice-without-the-whole-object-checksum."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ranged-get-with-checksum-mode-serves-the-slice-without-the-whole-object-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "ledger/entries.dat"


def _delete_ignoring(fn, *codes):
    def remove():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return remove


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With checksum mode on, a full GET returns the stored SHA-256 of the body while a byte-range
    GET returns exactly the requested slice and no whole-object checksum it could not match.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rngck-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_delete_ignoring(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = b"".join(f"entry-{i:05d};".encode() for i in range(400))
    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ChecksumAlgorithm="SHA256")
    ctx.on_cleanup(_delete_ignoring(lambda: s3.delete_object(Bucket=bucket, Key=_KEY), "NoSuchKey"))
    whole = _sha256_b64(body)
    assert put.get("ChecksumSHA256") == whole, (
        f"PutObject reported ChecksumSHA256 {put.get('ChecksumSHA256')!r}, expected {whole!r}"
    )

    full = s3.get_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    full_body = full["Body"].read()
    assert full_body == body, f"the full GET returned {len(full_body)} bytes, expected {len(body)}"
    assert full.get("ChecksumSHA256") == whole, (
        f"the full GET carried ChecksumSHA256 {full.get('ChecksumSHA256')!r}, expected {whole!r}"
    )

    first, last = 120, 359
    part = s3.get_object(Bucket=bucket, Key=_KEY, Range=f"bytes={first}-{last}", ChecksumMode="ENABLED")
    status = part["ResponseMetadata"]["HTTPStatusCode"]
    sliced = part["Body"].read()
    assert status == 206, f"the ranged GET answered HTTP {status}, expected 206"
    assert sliced == body[first:last + 1], (
        f"the ranged GET returned {sliced[:40]!r}..., expected {body[first:first + 40]!r}..."
    )
    want_range = f"bytes {first}-{last}/{len(body)}"
    assert part.get("ContentRange") == want_range, (
        f"ContentRange was {part.get('ContentRange')!r}, expected {want_range!r}"
    )
    assert "ChecksumSHA256" not in part, (
        f"the ranged GET carried a whole-object ChecksumSHA256 {part.get('ChecksumSHA256')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
