"""list-objects-v1-names-the-checksum-algorithm-each-object-was-written-with."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-objects-v1-names-the-checksum-algorithm-each-object-was-written-with"
GROUP = "checksums"
SERVICES = ["s3"]

# Each object is written under one algorithm; the listing must echo that algorithm per key.
_ALGORITHMS = ("CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME", "SHA512")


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


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lov1ck")
    params = {"Bucket": name}
    # us-east-1 takes no LocationConstraint; every other Region requires its own.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return name


def _listed_algorithms(s3, bucket: str) -> dict:
    """Key -> ChecksumAlgorithm list as the version-1 listing reports it, every page read."""
    rows = {}
    for page in s3.get_paginator("list_objects").paginate(Bucket=bucket, MaxKeys=2):
        for entry in page.get("Contents", []):
            rows[entry["Key"]] = entry.get("ChecksumAlgorithm")
    return rows


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjects (version 1) names, per key, the checksum algorithm its upload used, for
    CRC64NVME and SHA512 as well as CRC32, CRC32C, SHA1 and SHA256, and HEAD agrees.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Object.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    expected = {}
    written = {}
    for alg in _ALGORITHMS:
        key = f"by-{alg.lower()}.txt"
        put = s3.put_object(
            Bucket=bucket, Key=key, Body=f"written under {alg}\n".encode(), ChecksumAlgorithm=alg
        )
        ctx.on_cleanup(
            _teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey", "NoSuchBucket")
        )
        expected[key] = [alg]
        written[key] = put.get(f"Checksum{alg}")
        assert written[key], f"PutObject under {alg} returned no Checksum{alg}"

    listed = _listed_algorithms(s3, bucket)
    assert set(listed) == set(expected), (
        f"the listing returned keys {sorted(listed)!r}; expected {sorted(expected)!r}"
    )
    for key, want in sorted(expected.items()):
        assert listed[key] == want, (
            f"ListObjects ChecksumAlgorithm for {key!r} was {listed[key]!r}; expected {want!r}"
        )

    for key, (alg,) in sorted(expected.items()):
        head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
        field = f"Checksum{alg}"
        assert head.get(field) == written[key], (
            f"HEAD of {key!r} with checksum mode enabled reported {field} {head.get(field)!r}; "
            f"PutObject returned {written[key]!r}"
        )
        values = sorted(k for k in head if k.startswith("Checksum") and k != "ChecksumType")
        assert values == [field], (
            f"HEAD of {key!r} carried checksum fields {values!r}; expected only {field!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
