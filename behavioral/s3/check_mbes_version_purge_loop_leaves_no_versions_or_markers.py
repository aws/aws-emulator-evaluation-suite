"""mbes-version-purge-loop-leaves-no-versions-or-markers."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-version-purge-loop-leaves-no-versions-or-markers"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"
_NO_SUCH_BUCKET_MSG = "The specified bucket does not exist"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A loop that lists versions, deletes them by id and repeats converges to empty: a bucket
    holding current versions, noncurrent versions and a delete marker must, after one round of
    Quiet deletes, list neither `Versions` nor `DeleteMarkers`, and the bucket is then deletable.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "logs")
    service = bucket.split("-service-", 1)[0]
    k1, k2 = f"{service}-file1.txt", f"{service}-file2.txt"
    s3.put_object(Bucket=bucket, Key=k1, Body=_FILE1)
    s3.put_object(Bucket=bucket, Key=k1, Body=_FILE2)  # k1 now has a noncurrent version
    s3.put_object(Bucket=bucket, Key=k2, Body=_FILE2)
    s3.delete_object(Bucket=bucket, Key=k2)            # k2 now has a marker over its version

    before = _entries(ctx, bucket)
    assert sorted((e[0], e[1]) for e in before) == sorted(
        [("version", k1), ("version", k1), ("version", k2), ("marker", k2)]), (
        f"the built history must be two k1 versions, one k2 version and one k2 marker; got {before!r}"
    )

    rounds = 0
    while True:
        resp = s3.list_object_versions(Bucket=bucket)
        objs = [{"Key": e["Key"], "VersionId": e["VersionId"]}
                for e in (resp.get("Versions") or []) + (resp.get("DeleteMarkers") or [])]
        if not objs:
            break
        rounds += 1
        assert rounds <= 3, f"the purge loop must converge; round {rounds} still lists {objs!r}"
        out = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        assert "Deleted" not in out and "Errors" not in out, (
            f"a Quiet delete with no failures must report neither Deleted nor Errors; got "
            f"{ {k: v for k, v in out.items() if k != 'ResponseMetadata'}!r}"
        )
    assert rounds == 1, f"four entries fit one page, so one round must purge them; took {rounds}"

    final = s3.list_object_versions(Bucket=bucket)
    assert "Versions" not in final and "DeleteMarkers" not in final, (
        f"a purged bucket must OMIT both Versions and DeleteMarkers; got Versions="
        f"{final.get('Versions')!r} DeleteMarkers={final.get('DeleteMarkers')!r}"
    )
    s3.delete_bucket(Bucket=bucket)
    code, status, message = _error(lambda: s3.list_object_versions(Bucket=bucket))
    assert (code, status, message) == ("NoSuchBucket", 404, _NO_SUCH_BUCKET_MSG), (
        f"a purged bucket must be deletable, after which listing its versions is NoSuchBucket; got "
        f"{(code, status, message)!r} instead of ('NoSuchBucket', 404, {_NO_SUCH_BUCKET_MSG!r})"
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
        # us-east-1 is the one region CreateBucket rejects an explicit LocationConstraint for.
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
