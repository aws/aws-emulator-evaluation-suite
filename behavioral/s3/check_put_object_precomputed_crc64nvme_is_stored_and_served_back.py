"""put-object-precomputed-crc64nvme-is-stored-and-served-back."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-object-precomputed-crc64nvme-is-stored-and-served-back'
GROUP = 'checksums'
SERVICES = ['s3']

_PAYLOAD = b"ledger line 0001: opening balance 42.17\nledger line 0002: deposit 8.03\n" * 37


def _crc64nvme_b64(data: bytes) -> str:
    """CRC-64/NVME (reflected 0x9A6C9329AC4BC9B5, all-ones init and xorout), base64 big-endian."""
    crc = 0xFFFFFFFFFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x9A6C9329AC4BC9B5 if crc & 1 else crc >> 1
    crc ^= 0xFFFFFFFFFFFFFFFF
    return base64.b64encode(crc.to_bytes(8, "big")).decode()


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _own_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-crc64nv-")
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutObject carrying a precomputed CRC64NVME is stored with that full-object checksum, which
    GetObject, HeadObject and GetObjectAttributes return beside the unchanged bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    key = "statements/crc64nvme.txt"
    expected = _crc64nvme_b64(_PAYLOAD)

    put = s3.put_object(
        Bucket=bucket, Key=key, Body=_PAYLOAD,
        ChecksumAlgorithm="CRC64NVME", ChecksumCRC64NVME=expected,
    )
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert put.get("ChecksumCRC64NVME") == expected, (
        f"PutObject answered ChecksumCRC64NVME {put.get('ChecksumCRC64NVME')!r}, expected {expected!r}"
    )
    assert put.get("ChecksumType") == "FULL_OBJECT", (
        f"PutObject answered ChecksumType {put.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    body = got["Body"].read()
    assert body == _PAYLOAD, f"GetObject returned {len(body)} bytes that differ from the {len(_PAYLOAD)} sent"
    assert got.get("ChecksumCRC64NVME") == expected, (
        f"GetObject ChecksumMode=ENABLED returned {got.get('ChecksumCRC64NVME')!r}, expected {expected!r}"
    )
    assert got.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObject returned ChecksumType {got.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )
    assert "ChecksumSHA256" not in got and "ChecksumCRC32" not in got, (
        f"GetObject returned a checksum of another algorithm: "
        f"{sorted(k for k in got if k.startswith('Checksum'))!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumCRC64NVME") == expected, (
        f"HeadObject ChecksumMode=ENABLED returned {head.get('ChecksumCRC64NVME')!r}, expected {expected!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ObjectSize"]
    )
    assert attrs.get("ObjectSize") == len(_PAYLOAD), (
        f"GetObjectAttributes ObjectSize {attrs.get('ObjectSize')!r}, expected {len(_PAYLOAD)}"
    )
    checksum = attrs.get("Checksum") or {}
    assert checksum.get("ChecksumCRC64NVME") == expected, (
        f"GetObjectAttributes Checksum {checksum!r}, expected ChecksumCRC64NVME {expected!r}"
    )
    assert checksum.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObjectAttributes ChecksumType {checksum.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
