
"""s3-pab-audit-walk-names-exactly-the-one-partial-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-audit-walk-names-exactly-the-one-partial-bucket"
GROUP = "public-access-block-audit"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListBuckets and reading each bucket's block singles out the one partial bucket.

    Of four buckets, the one whose four PublicAccessBlock members are not all True is named with its
    False member; a shared or last-written block document misnames or misses it.
    """
    s3 = ctx.client("s3")
    stem = ctx.unique_name("sim2real-scn-pab-walk-") + "-"
    created = [_new_bucket(ctx, s3, stem) for _ in range(4)]
    deviant_bucket = created[2]
    _put_pab(s3, deviant_bucket, IgnorePublicAcls=True, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)

    names, _pages = _list_prefixed(s3, stem)
    assert sorted(names) == sorted(created), (
        f"ListBuckets under the run's prefix must return exactly the four buckets created; got "
        f"{sorted(names)!r} for {sorted(created)!r}"
    )

    docs = {b: _pab(s3, b) for b in names}
    deviants = {b: [f for f in _FLAGS if d.get(f) is not True] for b, d in docs.items()
                if any(d.get(f) is not True for f in _FLAGS)}
    assert deviants == {deviant_bucket: ["BlockPublicAcls"]}, (
        f"the walk must find exactly one deviant bucket, missing exactly BlockPublicAcls; it found "
        f"{deviants!r} (documents: {docs!r})"
    )


# ===== helpers (self-contained) =====

def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



def _list_prefixed(s3, prefix: str, page_size: int = 1000) -> tuple[list[str], int]:
    """Every bucket name ListBuckets returns under Prefix, following ContinuationToken.

    Returns (names, pages). Paginated because the account may be shared: another caller's buckets
    can sit beside ours, and ListBuckets pages once MaxBuckets is given.
    """
    names: list[str] = []
    pages = 0
    token = None
    while True:
        kwargs = {"Prefix": prefix, "MaxBuckets": page_size}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_buckets(**kwargs)
        pages += 1
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names, pages


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
