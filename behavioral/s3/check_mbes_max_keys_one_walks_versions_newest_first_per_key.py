"""mbes-max-keys-one-walks-versions-newest-first-per-key."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-max-keys-one-walks-versions-newest-first-per-key"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"


@tags("axis:happy-path", "cap:c2", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging ListObjectVersions with MaxKeys=1 visits every version and marker exactly once.

    Each page holds one entry, the key/version-id markers resume after it, and entries come
    key-ascending with each key's entries newest first, ending with IsTruncated false.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "backup")
    service = bucket.split("-service-", 1)[0]
    k1, k2 = f"{service}-file1.txt", f"{service}-file2.txt"
    written = []  # (key, version id) in write order
    written.append((k1, s3.put_object(Bucket=bucket, Key=k1, Body=_FILE1)["VersionId"]))
    written.append((k1, s3.put_object(Bucket=bucket, Key=k1, Body=_FILE2)["VersionId"]))
    written.append((k2, s3.put_object(Bucket=bucket, Key=k2, Body=_FILE1)["VersionId"]))
    written.append((k2, s3.delete_object(Bucket=bucket, Key=k2)["VersionId"]))  # a marker
    written.append((k2, s3.put_object(Bucket=bucket, Key=k2, Body=_FILE2)["VersionId"]))

    walked, pages, kwargs = [], 0, {}
    while True:
        page = s3.list_object_versions(Bucket=bucket, MaxKeys=1, **kwargs)
        pages += 1
        assert pages <= 10, f"five entries must be walked in five pages; still going at {pages}"
        rows = [(v["Key"], v["VersionId"]) for v in page.get("Versions") or []]
        rows += [(d["Key"], d["VersionId"]) for d in page.get("DeleteMarkers") or []]
        assert len(rows) == 1, f"MaxKeys=1 must return exactly one entry per page; page {pages} held {rows!r}"
        walked += rows
        if not page.get("IsTruncated"):
            break
        kwargs = {"KeyMarker": page["NextKeyMarker"], "VersionIdMarker": page["NextVersionIdMarker"]}

    assert len(walked) == len(written) == 5, f"the walk must visit all five entries once; walked {walked!r}"
    expected = sorted(written, key=lambda kv: (kv[0], -written.index(kv)))
    assert walked == expected, (
        f"entries must come key-ascending and newest-first within a key; expected {expected!r}, "
        f"walked {walked!r}"
    )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A versioned SSE-S3 bucket with public access blocked and a `<service>-service-` name infix.

    Cleanup is registered right after the create so a failing configuration call cannot strand it.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _entries(ctx, bucket: str, **kwargs) -> list[tuple]:
    """Every version then every delete marker, as (kind, key, version_id, is_latest), in S3's order.

    The lists are not merged: LastModified has one-second resolution, so a time order is ill-defined.
    """
    out: list[tuple] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        out += [("version", v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        out += [("marker", d["Key"], d["VersionId"], d["IsLatest"]) for d in page.get("DeleteMarkers") or []]
    return out


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker, 1000 per call; return how many were deleted."""
    s3 = ctx.client("s3")
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        for i in range(0, len(objs), 1000):
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        n += len(objs)
    return n


def _drop_bucket(ctx, bucket: str) -> None:
    """The cleanup: purge every version, then delete the bucket. A bucket already gone is fine."""
    from botocore.exceptions import ClientError

    try:
        _purge(ctx, bucket)
        ctx.client("s3").delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, int]:
    """(error code, HTTP status) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
