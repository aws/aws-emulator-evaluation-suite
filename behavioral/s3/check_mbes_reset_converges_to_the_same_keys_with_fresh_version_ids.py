"""mbes-reset-converges-to-the-same-keys-with-fresh-version-ids."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-reset-converges-to-the-same-keys-with-fresh-version-ids"
GROUP = "environment-fidelity"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Per-bucket reset (purge every version, re-put the seed) converges, re-minting ids that stay
    fresh across rounds AND across sibling service buckets seeded with byte-identical content.
    """
    s3 = ctx.client("s3")
    seen_ids: set[str] = set()
    for label in ("eks", "sagemaker"):
        bucket = _bucket(ctx, label)
        service = bucket.split("-service-", 1)[0]
        seed = {f"{service}-file1.txt": _FILE1, f"{service}-file2.txt": _FILE2}

        rounds = []
        for _ in range(2):
            _purge(ctx, bucket)
            for key, body in seed.items():
                s3.put_object(Bucket=bucket, Key=key, Body=body)
            rounds.append(_entries(ctx, bucket))

        for i, entries in enumerate(rounds, 1):
            assert len(entries) == 2, (
                f"{label} reset round {i} must leave exactly two entries; got {entries!r}"
            )
            assert sorted(e[1] for e in entries) == sorted(seed), (
                f"{label} reset round {i} must converge on the seed keys; got {entries!r}"
            )
            assert all(e[0] == "version" and e[3] is True for e in entries), (
                f"{label} reset round {i} must leave one latest version per key and no markers; "
                f"got {entries!r}"
            )
        first = {e[2] for e in rounds[0]}
        second = {e[2] for e in rounds[1]}
        assert not first & second, (
            f"{label}: S3 never reuses a version id, so the second reset's ids must all be new; "
            f"shared {first & second!r}"
        )
        assert not (first | second) & seen_ids, (
            f"{label}'s version ids must not collide with an earlier bucket's, even though both "
            f"were seeded with byte-identical content; shared {(first | second) & seen_ids!r}"
        )
        seen_ids |= first | second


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
