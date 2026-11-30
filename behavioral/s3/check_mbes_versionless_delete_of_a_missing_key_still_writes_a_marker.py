"""mbes-versionless-delete-of-a-missing-key-still-writes-a-marker."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-versionless-delete-of-a-missing-key-still-writes-a-marker"
GROUP = "versioned-delete"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a versioned bucket, deleting a key that never existed writes a marker — every time.

    Each versionless delete reports DeleteMarker true with a fresh marker id, so a loop of plain
    deletes never empties the version listing; only deletes by (Key, VersionId) converge.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "analytics")
    key = "never-written.txt"
    assert _entries(ctx, bucket) == [], "the fresh bucket must start with no history"

    ids = []
    for _ in range(2):
        out = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": key}]})
        deleted = out.get("Deleted") or []
        assert len(deleted) == 1 and deleted[0].get("DeleteMarker") is True, (
            f"a versionless delete of a missing key must report a new marker; got {deleted!r}"
        )
        ids.append(deleted[0]["DeleteMarkerVersionId"])
    assert ids[0] != ids[1] and "null" not in ids, f"each delete must mint its own marker id; got {ids!r}"

    entries = _entries(ctx, bucket)
    assert [(e[0], e[1]) for e in entries] == [("marker", key), ("marker", key)], (
        f"the bucket must now hold two markers for the key and no versions; got {entries!r}"
    )
    assert [e[2] for e in entries] == [ids[1], ids[0]] and [e[3] for e in entries] == [True, False], (
        f"the newer marker must list first and be the only latest; got {entries!r}"
    )


# ===== helpers (self-contained) =====


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The name keeps a `<service>-service-` infix so the reset's key derivation
    (`bucket.split("-service-", 1)[0]`) has something to split, behind the `sim2real-` prefix
    cleanup tooling matches. The purge-and-delete net is registered straight after the create,
    before any configuration call can fail and strand the bucket.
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
    """Every version then every delete marker, as (kind, key, version_id, is_latest).

    Each list keeps the order S3 returned it in (key ascending, newest first). The two lists are
    NOT merged: LastModified has one-second resolution, so a merge by time is not well defined.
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
