"""put-object-xxhash128-checksum-is-stored-and-served-back."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-object-xxhash128-checksum-is-stored-and-served-back'
GROUP = 'checksums'
SERVICES = ['s3']

_PAYLOAD = bytes(range(256)) * 19 + b"tail-marker"


def _quiet_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xxh128-")
    request = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_quiet_missing(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject with an XXHASH128 checksum stores it as the object's full-object checksum, and
    GetObject, HeadObject and GetObjectAttributes return that XXH3-128 digest of the stored bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "blobs/xxhash128.bin"
    digest = base64.b64encode(XXHash.compute_xxhash3_128(_PAYLOAD)).decode()

    put = s3.put_object(
        Bucket=bucket, Key=key, Body=_PAYLOAD,
        ChecksumAlgorithm="XXHASH128", ChecksumXXHASH128=digest,
    )
    ctx.on_cleanup(_quiet_missing(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert put.get("ChecksumXXHASH128") == digest, (
        f"PutObject answered ChecksumXXHASH128 {put.get('ChecksumXXHASH128')!r}, expected {digest!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = got["Body"].read()
    assert data == _PAYLOAD, f"GetObject returned {len(data)} bytes unlike the {len(_PAYLOAD)} stored"
    assert got.get("ChecksumXXHASH128") == digest, (
        f"GetObject ChecksumMode=ENABLED gave ChecksumXXHASH128 {got.get('ChecksumXXHASH128')!r}, "
        f"expected {digest!r}"
    )
    assert got.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObject gave ChecksumType {got.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumXXHASH128") == digest, (
        f"HeadObject ChecksumMode=ENABLED gave {head.get('ChecksumXXHASH128')!r}, expected {digest!r}"
    )

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["Checksum"])
    stored = attrs.get("Checksum") or {}
    assert stored.get("ChecksumXXHASH128") == digest, (
        f"GetObjectAttributes Checksum {stored!r}, expected ChecksumXXHASH128 {digest!r}"
    )
    assert stored.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObjectAttributes ChecksumType {stored.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
