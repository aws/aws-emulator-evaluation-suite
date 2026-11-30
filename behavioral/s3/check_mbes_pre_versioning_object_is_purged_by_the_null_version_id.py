"""mbes-pre-versioning-object-is-purged-by-the-null-version-id."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-pre-versioning-object-is-purged-by-the-null-version-id"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object written before versioning lists as VersionId "null" and is purged by that id.

    It stays listed as noncurrent after a versioned overwrite, and deleting both ids empties the history.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "data", versioned=False)
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    put = s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)
    assert "VersionId" not in put, f"an unversioned put must return no VersionId; got {put.get('VersionId')!r}"

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    newer = s3.put_object(Bucket=bucket, Key=key, Body=_FILE2)["VersionId"]
    assert newer != "null", "a put after enablement must mint a real version id"

    entries = _entries(ctx, bucket)
    assert entries == [("version", key, newer, True), ("version", key, "null", False)], (
        f"the history must be the new version (latest) over the pre-versioning 'null' one; got {entries!r}"
    )
    old = s3.get_object(Bucket=bucket, Key=key, VersionId="null")
    assert old["Body"].read() == _FILE1, "the 'null' version must still read the pre-versioning bytes"

    out = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": key, "VersionId": e[2]} for e in entries]})
    assert sorted(d["VersionId"] for d in out.get("Deleted") or []) == sorted([newer, "null"]), (
        f"both ids, the literal 'null' included, must be reported deleted; got {out!r}"
    )
    assert _entries(ctx, bucket) == [], "the purge must leave no history"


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
