"""mbes-delete-objects-reports-an-unknown-version-id-per-key."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-delete-objects-reports-an-unknown-version-id-per-key"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_BOGUS_VID = "sim2realnosuchversionid0000"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObjects reports an unknown version id as a per-key NoSuchVersion even when Quiet
    suppresses the matching Deleted entry, so a purge loop reading only Errors still sees it; the
    valid pair's silent removal is the positive control proving Quiet only ate the success side."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "auth")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    vid = s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)["VersionId"]
    keep = s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)["VersionId"]

    resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": key, "VersionId": vid},
        {"Key": key, "VersionId": _BOGUS_VID},
    ], "Quiet": True})
    assert not resp.get("Deleted"), (
        f"Quiet=True must suppress the Deleted entry for the valid pair; got {resp.get('Deleted')!r}"
    )
    errors = resp.get("Errors") or []
    assert len(errors) == 1, (
        f"the bogus pair must still produce exactly one Errors entry under Quiet; got {errors!r}"
    )
    err = errors[0]
    assert err.get("Code") == "NoSuchVersion", f"the per-key code must be NoSuchVersion; got {err!r}"
    assert err.get("Message") == "The specified version does not exist.", (
        f"the per-key message must be the stock NoSuchVersion text; got {err!r}"
    )
    assert (err.get("Key"), err.get("VersionId")) == (key, _BOGUS_VID), (
        f"the Errors entry must echo the Key and VersionId it refused; got {err!r}"
    )

    left = [e[2] for e in _entries(ctx, bucket)]
    assert left == [keep], (
        f"the valid pair's deletion must have actually happened despite Quiet hiding it, leaving "
        f"only the untouched version; got {left!r}"
    )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
