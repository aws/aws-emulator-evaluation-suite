"""mbes-deleting-the-latest-version-promotes-the-previous-one."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-deleting-the-latest-version-promotes-the-previous-one"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"
_FILE3 = b"sample content 3"

NO_SUCH_VERSION_MESSAGE = "The specified version does not exist."


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting the current version by id promotes the version directly beneath it, never an older one.

    The delete is permanent, writes no marker, and the deleted id reads NoSuchVersion with its exact
    message; done once per noncurrent version, as a purge does, each delete promotes one step only.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "api")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file2.txt"
    oldest = s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)["VersionId"]
    middle = s3.put_object(Bucket=bucket, Key=key, Body=_FILE2)["VersionId"]
    newest = s3.put_object(Bucket=bucket, Key=key, Body=_FILE3)["VersionId"]

    out = s3.delete_object(Bucket=bucket, Key=key, VersionId=newest)
    assert out.get("VersionId") == newest, f"the response must echo the deleted version id; got {out.get('VersionId')!r}"
    assert "DeleteMarker" not in out, f"a delete by version id writes no marker; got DeleteMarker={out.get('DeleteMarker')!r}"

    assert _entries(ctx, bucket) == [("version", key, middle, True), ("version", key, oldest, False)], (
        f"the version directly beneath the deleted one must be promoted, not the oldest; "
        f"got {_entries(ctx, bucket)!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=key)
    assert (got["VersionId"], got["Body"].read()) == (middle, _FILE2), "GetObject must serve the promoted middle version"
    gone = _error(lambda: s3.get_object(Bucket=bucket, Key=key, VersionId=newest))
    assert gone == ("NoSuchVersion", 404, NO_SUCH_VERSION_MESSAGE), (
        f"the deleted id must read NoSuchVersion/404 with the exact message; got {gone!r}"
    )

    out2 = s3.delete_object(Bucket=bucket, Key=key, VersionId=middle)
    assert out2.get("VersionId") == middle and "DeleteMarker" not in out2, (
        f"the second version-qualified delete must also echo its id and write no marker; got {out2!r}"
    )
    assert _entries(ctx, bucket) == [("version", key, oldest, True)], (
        f"only the oldest version may remain, now promoted; got {_entries(ctx, bucket)!r}"
    )
    got2 = s3.get_object(Bucket=bucket, Key=key)
    assert (got2["VersionId"], got2["Body"].read()) == (oldest, _FILE1), "GetObject must now serve the oldest version"
    gone2 = _error(lambda: s3.get_object(Bucket=bucket, Key=key, VersionId=middle))
    assert gone2 == ("NoSuchVersion", 404, NO_SUCH_VERSION_MESSAGE), (
        f"the second deleted id must also read NoSuchVersion/404 with the exact message; got {gone2!r}"
    )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 is the one region S3 refuses a LocationConstraint naming
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "audit"}]})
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


def _error(fn) -> tuple[str, int, str]:
    """(error code, HTTP status, message) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Message"]
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
