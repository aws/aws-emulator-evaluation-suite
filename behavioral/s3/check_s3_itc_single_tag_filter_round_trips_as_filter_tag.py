"""s3-itc-single-tag-filter-round-trips-as-filter-tag."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-single-tag-filter-round-trips-as-filter-tag"
GROUP = "itc-config-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lone tag filter round-trips as Filter.Tag, never promoted into an And block.

    The filter union has three arms; an emulator that normalises every filter into And (or drops
    it) changes which objects the configuration governs while still storing "a configuration".
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-tag-")
    cfg = {
        "Id": "tag-only",
        "Status": "Enabled",
        "Filter": {"Tag": {"Key": "department", "Value": "finance"}},
        "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}],
    }
    _put(s3, bucket, cfg)
    got = _get(s3, bucket, cfg["Id"])
    assert sorted(got.get("Filter") or {}) == ["Tag"], (
        f"a lone tag filter must come back under exactly the `Tag` arm; Filter is {got.get('Filter')!r}"
    )
    assert got == cfg, f"the stored document must read back verbatim {cfg!r}; got {got!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _get(s3, bucket: str, config_id: str) -> dict:
    """The stored document, exactly as GetBucketIntelligentTieringConfiguration returns it."""
    return s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config_id)["IntelligentTieringConfiguration"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
