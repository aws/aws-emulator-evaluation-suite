"""annotation-crc64nvme-checksum-is-stored-and-returned-per-payload."""
from __future__ import annotations

import base64

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-crc64nvme-checksum-is-stored-and-returned-per-payload"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _crc64nvme(data: bytes) -> str:
    """Base64 of the big-endian CRC-64/NVME of ``data``, the form of x-amz-checksum-crc64nvme."""
    return base64.b64encode(checksums.crc64nvme(data).to_bytes(8, "big")).decode("ascii")


def _make_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation written with ChecksumAlgorithm CRC64NVME keeps the CRC-64/NVME of its payload:
    the put returns it, a checksum-mode read returns it with the bytes, and a rewrite replaces it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-anncrc64-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "shipments/manifest-07.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"sku,qty\nA-100,4\nB-220,9\n")
    name = "inspection-note"

    first = b'{"inspector": "station-3", "verdict": "accepted", "pallets": 4}'
    first_sum = _crc64nvme(first)
    put = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=first,
        ChecksumAlgorithm="CRC64NVME",
    )
    assert put.get("ChecksumCRC64NVME") == first_sum, (
        f"PutObjectAnnotation returned ChecksumCRC64NVME={put.get('ChecksumCRC64NVME')!r}; "
        f"the CRC-64/NVME of the payload is {first_sum!r}"
    )

    got = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    body = got["AnnotationPayload"].read()
    assert body == first, f"GetObjectAnnotation returned {body!r}, wrote {first!r}"
    assert got.get("ChecksumCRC64NVME") == first_sum, (
        f"GetObjectAnnotation returned ChecksumCRC64NVME={got.get('ChecksumCRC64NVME')!r}, "
        f"want the stored {first_sum!r}"
    )
    assert got.get("ChecksumType") == "FULL_OBJECT", (
        f"a single-payload CRC64NVME checksum reads back as ChecksumType "
        f"{got.get('ChecksumType')!r}, want 'FULL_OBJECT'"
    )

    second = b'{"inspector": "station-5", "verdict": "held", "pallets": 3}'
    second_sum = _crc64nvme(second)
    assert second_sum != first_sum, "the two payloads must carry different checksums"
    again = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=second,
        ChecksumAlgorithm="CRC64NVME",
    )
    assert again.get("ChecksumCRC64NVME") == second_sum, (
        f"the rewrite returned ChecksumCRC64NVME={again.get('ChecksumCRC64NVME')!r}, "
        f"want {second_sum!r}"
    )
    reread = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    assert reread["AnnotationPayload"].read() == second, "the rewrite did not replace the payload"
    assert reread.get("ChecksumCRC64NVME") == second_sum, (
        f"after the rewrite GetObjectAnnotation returned ChecksumCRC64NVME="
        f"{reread.get('ChecksumCRC64NVME')!r}, want {second_sum!r} rather than the first "
        f"payload's {first_sum!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
