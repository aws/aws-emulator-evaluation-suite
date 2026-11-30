"""s3-itc-get-per-id-matches-each-list-entry."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-itc-get-per-id-matches-each-list-entry"
GROUP = "itc-config-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Get by each of three differently-filtered Ids returns exactly that Id's List entry.
    List must report exactly the three Ids, each equal to what was stored; an implementation that keys
    Get on the bucket alone and returns one document fails.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-ids-")
    configs = [
        {"Id": "alpha", "Status": "Enabled", "Filter": {"Prefix": "a/"},
         "Tierings": [{"Days": 120, "AccessTier": "ARCHIVE_ACCESS"}]},
        {"Id": "beta", "Status": "Enabled", "Filter": {"Tag": {"Key": "tier", "Value": "cold"}},
         "Tierings": [{"Days": 365, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]},
        {"Id": "gamma", "Status": "Disabled",
         "Filter": {"And": {"Prefix": "g/", "Tags": [{"Key": "x", "Value": "1"}, {"Key": "y", "Value": "2"}]}},
         "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"},
                 {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}]},
    ]
    for cfg in configs:
        _put(s3, bucket, cfg)
    # IntelligentTieringConfigurationList documents no order, so entries are keyed by Id.
    entries = sorted(s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket).get(
        "IntelligentTieringConfigurationList") or [], key=lambda e: e.get("Id", ""))
    assert [e["Id"] for e in entries] == ["alpha", "beta", "gamma"], (
        f"List must report the three stored Ids; it reports {[e.get('Id') for e in entries]!r}"
    )
    for entry, cfg in zip(entries, configs):
        assert entry == cfg, f"List entry {entry.get('Id')!r} must equal what was stored {cfg!r}; got {entry!r}"
        got = _get(s3, bucket, cfg["Id"])
        assert got == entry, f"Get {cfg['Id']!r} must equal its List entry {entry!r}; got {got!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in ctx.region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    s3 = ctx.client("s3")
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
