"""s3-inventory-filter-prefix-selects-the-same-objects-as-a-prefix-listing."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-filter-prefix-selects-the-same-objects-as-a-prefix-listing"
GROUP = "inventory-config-source-selection"
SERVICES = ["s3"]

#: No trailing slash, so a key that merely continues the prefix's characters is still in scope.
_FILTER_PREFIX = "inventory-data"

#: "inventory-datastore-note.txt" is in scope because a prefix is a byte prefix; an implementation
#: that treats it as a path segment diverges only on that key.
_INSIDE = ["inventory-data/2026/part-0.csv", "inventory-datastore-note.txt"]
_OUTSIDE = ["inventory/2026/part-0.csv", "logs/other.txt"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inventory configuration's Filter.Prefix round-trips and selects exactly the keys a
    ListObjectsV2 prefix listing returns, treating the prefix as bytes rather than a path segment.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory.html
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")

    for key in _INSIDE + _OUTSIDE:
        s3.put_object(Bucket=src, Key=key, Body=key.encode())

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="SourceScoped",
        InventoryConfiguration={
            "Id": "SourceScoped",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Filter": {"Prefix": _FILTER_PREFIX},
            "Destination": {"S3BucketDestination": {
                "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
        },
    )

    # Cardinality of the seed FIRST: a selection assertion over an empty bucket grades nothing.
    everything = _keys(s3, src)
    assert everything == sorted(_INSIDE + _OUTSIDE), (
        f"the seed must be readable in full before the predicate can be graded; the bucket lists "
        f"{everything!r}, expected {sorted(_INSIDE + _OUTSIDE)!r}"
    )

    declared = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="SourceScoped")["InventoryConfiguration"]["Filter"]["Prefix"]
    assert declared == _FILTER_PREFIX, (
        f"the configuration's source prefix must round-trip verbatim before it can be used as the "
        f"predicate under test; got {declared!r}"
    )

    selected = _keys(s3, src, prefix=declared)
    assert selected == sorted(_INSIDE), (
        f"the object set the declared source prefix {declared!r} selects must be exactly "
        f"{sorted(_INSIDE)!r}; ListObjectsV2 returned {selected!r}. The near-miss key "
        f"'inventory-datastore-note.txt' is INSIDE the scope because a prefix is a byte prefix, not "
        f"a path segment"
    )
    for key in _OUTSIDE:
        assert key not in selected, (
            f"{key!r} must be excluded by the source prefix {declared!r} while remaining present in "
            f"the bucket; the selection was {selected!r}"
        )
        s3.head_object(Bucket=src, Key=key)  # still there — excluded, not deleted


def _keys(s3, bucket: str, prefix: str | None = None) -> list[str]:
    """Every key, sorted, paginated. Server-side prefix filtering narrows a page, never bounds it."""
    kwargs = {"Bucket": bucket}
    if prefix is not None:
        kwargs["Prefix"] = prefix
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(**kwargs):
        keys += [o["Key"] for o in page.get("Contents") or []]
    return sorted(keys)


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
