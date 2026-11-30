
"""s3-pab-list-buckets-prefix-and-max-buckets-page-the-audit-walk."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-list-buckets-prefix-and-max-buckets-page-the-audit-walk"
GROUP = "public-access-block-audit"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A paginated ListBuckets audit walk still attributes the one partial bucket correctly when it
    only appears after following ContinuationToken, instead of losing or misnaming it across the
    page boundary.
    """
    s3 = ctx.client("s3")
    stem = ctx.unique_name("sim2real-scn-pab-page-") + "-"
    created = sorted(_new_bucket(ctx, s3, stem) for _ in range(3))
    deviant = created[-1]
    _put_pab(s3, deviant, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    first = s3.list_buckets(Prefix=stem, MaxBuckets=2)
    page1 = [b["Name"] for b in first.get("Buckets") or []]
    assert page1 == created[:2], (
        f"MaxBuckets=2 over three matching buckets must return the first two in name order; got {page1!r}"
    )
    token = first.get("ContinuationToken")
    assert token, f"a truncated page must carry a ContinuationToken; the response had {sorted(first)!r}"

    second = s3.list_buckets(Prefix=stem, MaxBuckets=2, ContinuationToken=token)
    page2 = [b["Name"] for b in second.get("Buckets") or []]
    assert page2 == created[2:], (
        f"the second page must hold exactly the one remaining bucket, {deviant!r}; got {page2!r}"
    )
    assert not second.get("ContinuationToken"), (
        f"the last page must carry no ContinuationToken; got {second.get('ContinuationToken')!r}"
    )

    docs = {b: _pab(s3, b) for b in page1 + page2}
    deviants = {
        b: [f for f in _FLAGS if docs[b].get(f) is not True]
        for b in docs
        if any(docs[b].get(f) is not True for f in _FLAGS)
    }
    assert deviants == {deviant: ["BlockPublicAcls"]}, (
        f"the walk must find exactly one deviant bucket, the one that only appears on the page "
        f"reached through ContinuationToken, missing exactly BlockPublicAcls; it found {deviants!r} "
        f"(documents: {docs!r})"
    )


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
    """Delete every object VERSION and delete marker, then the bucket; raise unless already gone."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
