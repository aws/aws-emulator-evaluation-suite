"""put-object-xxhash64-checksum-is-stored-and-returned-on-every-read."""

from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-xxhash64-checksum-is-stored-and-returned-on-every-read"
GROUP = "data_integrity"
SERVICES = ["s3"]

_KEY = "ledger/batch-0042.csv"
_BODY = b"id,amount\n" + b"".join(f"{i},{i * 7 % 1000}\n".encode() for i in range(400))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xxh64-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutObject asking for XXHASH64 stores the digest of the bytes as a full-object checksum;
    HeadObject, GetObject and GetObjectAttributes return that value, and ListObjectsV2 the algorithm.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    expected = base64.b64encode(XXHash.compute_xxhash64(_BODY)).decode()

    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ChecksumAlgorithm="XXHASH64")
    assert put.get("ChecksumXXHASH64") == expected, (
        f"PutObject echoed ChecksumXXHASH64 {put.get('ChecksumXXHASH64')!r}, expected {expected!r}"
    )
    assert put.get("ChecksumType") == "FULL_OBJECT", (
        f"PutObject reported ChecksumType {put.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    head = s3.head_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    assert head.get("ChecksumXXHASH64") == expected, (
        f"HeadObject returned ChecksumXXHASH64 {head.get('ChecksumXXHASH64')!r}, expected {expected!r}"
    )
    assert head["ContentLength"] == len(_BODY), (
        f"HeadObject ContentLength {head['ContentLength']!r}, expected {len(_BODY)!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    data = got["Body"].read()
    assert data == _BODY, f"GetObject returned {len(data)} bytes that differ from the {len(_BODY)} stored"
    assert got.get("ChecksumXXHASH64") == expected, (
        f"GetObject returned ChecksumXXHASH64 {got.get('ChecksumXXHASH64')!r}, expected {expected!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=_KEY, ObjectAttributes=["Checksum", "ObjectSize"]
    )
    checksum = attrs.get("Checksum", {})
    assert checksum.get("ChecksumXXHASH64") == expected, (
        f"GetObjectAttributes Checksum was {checksum!r}, expected ChecksumXXHASH64 {expected!r}"
    )
    assert checksum.get("ChecksumType") == "FULL_OBJECT", (
        f"GetObjectAttributes ChecksumType {checksum.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )
    assert attrs["ObjectSize"] == len(_BODY), (
        f"GetObjectAttributes ObjectSize {attrs['ObjectSize']!r}, expected {len(_BODY)!r}"
    )

    listed = [
        obj
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
        if obj["Key"] == _KEY
    ]
    assert len(listed) == 1, f"ListObjectsV2 listed the key {len(listed)} times, expected once"
    assert listed[0].get("ChecksumAlgorithm") == ["XXHASH64"], (
        f"ListObjectsV2 ChecksumAlgorithm {listed[0].get('ChecksumAlgorithm')!r}, expected ['XXHASH64']"
    )
    assert listed[0].get("ChecksumType") == "FULL_OBJECT", (
        f"ListObjectsV2 ChecksumType {listed[0].get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
