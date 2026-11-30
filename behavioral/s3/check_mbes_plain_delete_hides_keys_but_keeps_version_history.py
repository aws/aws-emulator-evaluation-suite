"""mbes-plain-delete-hides-keys-but-keeps-version-history."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-plain-delete-hides-keys-but-keeps-version-history"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"

#: The exact message real AWS returns with NoSuchKey on a key hidden by a delete marker.
_NO_SUCH_KEY_MSG = "The specified key does not exist."


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Deleting without version ids empties the key listing but leaves every version plus a marker.

    GetObject answers NoSuchKey with x-amz-delete-marker, while ListObjectVersions still finds history.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "data")
    service = bucket.split("-service-", 1)[0]
    keys = [f"{service}-file1.txt", f"{service}-file2.txt"]
    for key, body in zip(keys, (_FILE1, _FILE2)):
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
    deleted = resp.get("Deleted") or []
    assert sorted(d["Key"] for d in deleted) == sorted(keys), f"both keys must be reported deleted; got {resp!r}"
    assert all(d.get("DeleteMarker") is True and d.get("DeleteMarkerVersionId") for d in deleted), (
        f"a delete without a version id in a versioned bucket must CREATE a marker; got {deleted!r}"
    )

    listed = s3.list_objects_v2(Bucket=bucket)
    assert listed.get("KeyCount") == 0 and "Contents" not in listed, (
        f"the key listing must be empty once every key has a marker; got KeyCount="
        f"{listed.get('KeyCount')!r} Contents={listed.get('Contents')!r}"
    )

    try:
        s3.get_object(Bucket=bucket, Key=keys[0])
        raise AssertionError(f"GetObject on {keys[0]!r} must fail once its latest version is a marker")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message")
        headers = exc.response["ResponseMetadata"]["HTTPHeaders"]
        assert code == "NoSuchKey", f"a key whose latest version is a marker reads as NoSuchKey; got {code!r}"
        assert message == _NO_SUCH_KEY_MSG, (
            f"the NoSuchKey answer must carry the exact message {_NO_SUCH_KEY_MSG!r}; got {message!r}"
        )
        assert headers.get("x-amz-delete-marker") == "true", (
            f"the 404 must flag the delete marker in x-amz-delete-marker; headers carry "
            f"{headers.get('x-amz-delete-marker')!r}"
        )

    entries = _entries(ctx, bucket)
    versions = [e for e in entries if e[0] == "version"]
    markers = [e for e in entries if e[0] == "marker"]
    assert len(versions) == 2 and all(e[3] is False for e in versions), (
        f"both seeded versions must survive as NONCURRENT; got {versions!r}"
    )
    assert len(markers) == 2 and all(e[3] is True for e in markers), (
        f"each key must carry exactly one latest delete marker; got {markers!r}"
    )

    probe = s3.list_object_versions(Bucket=bucket, MaxKeys=1)
    seen = len(probe.get("Versions") or []) + len(probe.get("DeleteMarkers") or [])
    assert seen == 1 and probe.get("IsTruncated") is True, (
        f"the verifier's MaxKeys=1 probe must still find one entry, with more behind it, after a "
        f"plain delete; it saw {seen} entries, IsTruncated={probe.get('IsTruncated')!r}"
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
