
"""s3-pab-new-bucket-reads-back-all-four-blocks-on."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-pab-new-bucket-reads-back-all-four-blocks-on"
GROUP = "public-access-block-audit"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket created with an explicit ObjectOwnership of ObjectWriter still defaults every
    PublicAccessBlockConfiguration member to True: the two creation defaults are independent, and
    neither argument changes the other.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-new-", ObjectOwnership="ObjectWriter")

    cfg = _pab(s3, bucket)
    assert sorted(cfg) == sorted(_FLAGS), (
        f"the default PublicAccessBlockConfiguration must carry exactly the four members {sorted(_FLAGS)!r}; "
        f"got {cfg!r}"
    )
    assert all(cfg[f] is True for f in _FLAGS), (
        f"a bucket created with ObjectOwnership=ObjectWriter and no public-access arguments must "
        f"still default all four blocks to True; got {cfg!r}"
    )

    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert [r.get("ObjectOwnership") for r in rules] == ["ObjectWriter"], (
        f"an explicit ObjectOwnership must be honored, not overridden by the PublicAccessBlock "
        f"default; got {rules!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    if ctx.region != "us-east-1":  # us-east-1 rejects an explicit LocationConstraint on CreateBucket
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
