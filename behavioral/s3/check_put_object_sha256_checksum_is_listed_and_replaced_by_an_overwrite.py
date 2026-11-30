"""put-object-sha256-checksum-is-listed-and-replaced-by-an-overwrite."""

from __future__ import annotations

import base64
import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-sha256-checksum-is-listed-and-replaced-by-an-overwrite"
GROUP = "data_integrity"
SERVICES = ["s3"]

_KEY = "reports/q3.txt"
_FIRST = b"quarter=3\nrevenue=1200\ncost=800\n" * 40
_SECOND = b"quarter=3\nrevenue=1250\ncost=790\nrevised=yes\n" * 40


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


def _listing(s3, bucket: str) -> dict:
    rows = [
        obj
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
        if obj["Key"] == _KEY
    ]
    assert len(rows) == 1, f"ListObjectsV2 listed the key {len(rows)} times, expected once"
    return rows[0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SHA256 PutObject stores the body's digest, listed and returned only on request; an overwrite
    uploaded with SHA512 replaces both the algorithm and the value S3 reports for the key.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sha256ow-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    sha256 = base64.b64encode(hashlib.sha256(_FIRST).digest()).decode()
    put = s3.put_object(Bucket=bucket, Key=_KEY, Body=_FIRST, ChecksumAlgorithm="SHA256")
    assert put.get("ChecksumSHA256") == sha256, (
        f"PutObject echoed ChecksumSHA256 {put.get('ChecksumSHA256')!r}, expected {sha256!r}"
    )

    plain = s3.head_object(Bucket=bucket, Key=_KEY)
    assert "ChecksumSHA256" not in plain, (
        f"HeadObject without ChecksumMode returned ChecksumSHA256 {plain.get('ChecksumSHA256')!r}"
    )
    # This client sends GetObject without x-amz-checksum-mode, which the SDK otherwise adds.
    bare = ctx.client("s3", config=Config(response_checksum_validation="when_required"))
    unasked = bare.get_object(Bucket=bucket, Key=_KEY)
    assert unasked["Body"].read() == _FIRST, "GetObject without ChecksumMode did not return the body"
    assert "ChecksumSHA256" not in unasked, (
        f"GetObject without ChecksumMode returned ChecksumSHA256 {unasked.get('ChecksumSHA256')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    assert head.get("ChecksumSHA256") == sha256, (
        f"HeadObject returned ChecksumSHA256 {head.get('ChecksumSHA256')!r}, expected {sha256!r}"
    )
    first_row = _listing(s3, bucket)
    assert first_row.get("ChecksumAlgorithm") == ["SHA256"], (
        f"ListObjectsV2 ChecksumAlgorithm {first_row.get('ChecksumAlgorithm')!r}, expected ['SHA256']"
    )
    assert first_row.get("ChecksumType") == "FULL_OBJECT", (
        f"ListObjectsV2 ChecksumType {first_row.get('ChecksumType')!r}, expected 'FULL_OBJECT'"
    )

    sha512 = base64.b64encode(hashlib.sha512(_SECOND).digest()).decode()
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_SECOND, ChecksumAlgorithm="SHA512")

    second_row = _listing(s3, bucket)
    assert second_row.get("ChecksumAlgorithm") == ["SHA512"], (
        f"after the overwrite ListObjectsV2 ChecksumAlgorithm {second_row.get('ChecksumAlgorithm')!r}, "
        "expected ['SHA512']"
    )
    assert second_row["Size"] == len(_SECOND), (
        f"after the overwrite ListObjectsV2 Size {second_row['Size']!r}, expected {len(_SECOND)!r}"
    )
    attrs = s3.get_object_attributes(Bucket=bucket, Key=_KEY, ObjectAttributes=["Checksum"])
    checksum = attrs.get("Checksum", {})
    assert checksum.get("ChecksumSHA512") == sha512, (
        f"GetObjectAttributes Checksum was {checksum!r}, expected ChecksumSHA512 {sha512!r}"
    )
    assert "ChecksumSHA256" not in checksum, (
        f"GetObjectAttributes still reported the replaced ChecksumSHA256 {checksum!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    assert got["Body"].read() == _SECOND, "GetObject after the overwrite did not return the second body"
    assert got.get("ChecksumSHA512") == sha512 and "ChecksumSHA256" not in got, (
        f"GetObject reported SHA512 {got.get('ChecksumSHA512')!r} and SHA256 {got.get('ChecksumSHA256')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
