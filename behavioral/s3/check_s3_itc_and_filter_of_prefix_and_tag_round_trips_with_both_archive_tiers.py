"""s3-itc-and-filter-of-prefix-and-tag-round-trips-with-both-archive-tiers."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-itc-and-filter-of-prefix-and-tag-round-trips-with-both-archive-tiers"
GROUP = "itc-config-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A prefix-plus-tag Intelligent-Tiering filter round-trips nested under Filter.And with both
    archive tiers, identically through Get and as the single List entry.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-and-")
    cfg = {
        "Id": "MyIntelligentTieringConfig",
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": "documents/",
                            "Tags": [{"Key": "department", "Value": "finance"}]}},
        "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"},
                 {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}],
    }
    _put(s3, bucket, cfg)

    got = _get(s3, bucket, cfg["Id"])
    assert got == cfg, f"GetBucketIntelligentTieringConfiguration must return the stored document {cfg!r}; got {got!r}"

    listed = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket)
    entries = listed.get("IntelligentTieringConfigurationList") or []
    assert len(entries) == 1, f"one configuration was stored, List reports {len(entries)}: {entries!r}"
    assert entries[0] == cfg, f"the List entry must equal the stored document; got {entries[0]!r}"
    assert listed["IsTruncated"] is False, f"one entry cannot be a truncated page; IsTruncated={listed['IsTruncated']!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless NoSuchBucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket.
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
    except Exception as exc:  # noqa: BLE001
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
