
"""s3-pab-three-member-put-reads-back-the-omitted-member-false."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-pab-three-member-put-reads-back-the-omitted-member-false"
GROUP = "public-access-block-audit"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PutPublicAccessBlock naming three members replaces the document rather than merging into
    the all-True default: the omitted BlockPublicAcls reads back as an explicit False."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-three-")

    before = _pab(s3, bucket)
    assert before.get("BlockPublicAcls") is True, (
        f"precondition: a new bucket starts with BlockPublicAcls True, so the put below has something "
        f"to overwrite; got {before!r}"
    )

    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)

    after = _pab(s3, bucket)
    assert sorted(after) == sorted(_FLAGS), (
        f"the read-back document must still carry all four members, the omitted one included; got "
        f"{after!r}"
    )
    assert after == {"BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                     "RestrictPublicBuckets": True}, (
        f"the omitted BlockPublicAcls must read back as an explicit False (the put replaces the "
        f"document, it does not merge into the all-True default); got {after!r}"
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
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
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
