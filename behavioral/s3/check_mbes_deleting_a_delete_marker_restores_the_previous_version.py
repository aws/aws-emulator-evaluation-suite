"""mbes-deleting-a-delete-marker-restores-the-previous-version."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-deleting-a-delete-marker-restores-the-previous-version"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"
_NO_SUCH_KEY_MSG = "The specified key does not exist."


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting a delete marker by its version id restores the key: the newest surviving data version
    becomes current and is flagged latest, and DeleteObjects reports the removal as a marker
    deletion of that exact id.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "auth")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)
    newest = s3.put_object(Bucket=bucket, Key=key, Body=_FILE2)["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=key)["VersionId"]
    exc = _error(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert exc.response["Error"]["Code"] == "NoSuchKey", (
        f"behind the marker the key must read NoSuchKey; got {exc.response['Error']['Code']!r}"
    )
    assert exc.response["Error"]["Message"] == _NO_SUCH_KEY_MSG, (
        f"expected message {_NO_SUCH_KEY_MSG!r}, got {exc.response['Error']['Message']!r}"
    )

    out = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": key, "VersionId": marker}]})
    assert out.get("Deleted") == [{"Key": key, "VersionId": marker, "DeleteMarker": True,
                                   "DeleteMarkerVersionId": marker}], (
        f"removing the marker must be reported as a marker deletion of that id; got {out.get('Deleted')!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=key)
    assert got["VersionId"] == newest, f"the newest data version {newest!r} must be current; got {got['VersionId']!r}"
    assert got["Body"].read() == _FILE2, "the restored current object must carry the newest bytes"
    latest = [e for e in _entries(ctx, bucket) if e[3]]
    assert latest == [("version", key, newest, True)], (
        f"exactly the newest data version must be flagged latest; got {latest!r}"
    )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one region CreateBucket rejects a LocationConstraint for; not a region pin.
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
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True})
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


def _error(fn):
    """The ClientError of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
