"""s3-inventory-configuration-reads-identically-through-a-foreign-regional-endpoint."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-configuration-reads-identically-through-a-foreign-regional-endpoint"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An inventory configuration reads back identically through a client configured for ANOTHER region.

    The sub-resource is bucket-scoped, not client-region-scoped: a client whose SDK resolves the
    bucket into a foreign regional endpoint must still see the same document, not an empty read.
    """
    s3 = ctx.client("s3")

    # The foreign region is derived, never hardcoded: with a literal us-east-1 this check would be
    # vacuous whenever the account happens to be in us-east-1, and a vacuous check reads as coverage.
    foreign = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    assert foreign != ctx.region, (
        f"the foreign endpoint must differ from the bucket's region for this check to grade "
        f"anything; both resolved to {ctx.region!r}"
    )

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="CrossRegion",
        InventoryConfiguration={
            "Id": "CrossRegion",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Filter": {"Prefix": "inventory-data"},
            "Destination": {"S3BucketDestination": {
                "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
        },
    )

    home_doc = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="CrossRegion")["InventoryConfiguration"]
    assert home_doc.get("Filter") == {"Prefix": "inventory-data"}, (
        f"the home-region read must resolve the written configuration before the foreign read can be "
        f"compared against it; got {home_doc!r}"
    )

    other = ctx.client("s3", region=foreign)
    foreign_doc = other.get_bucket_inventory_configuration(
        Bucket=src, Id="CrossRegion")["InventoryConfiguration"]
    assert foreign_doc == home_doc, (
        f"the configuration read through the {foreign!r} endpoint must be the same document as the "
        f"one read through {ctx.region!r}; the foreign read returned {foreign_doc!r} against "
        f"{home_doc!r}"
    )

    # And the bucket really is in the home region, so the read above genuinely crossed one.
    located = other.get_bucket_location(Bucket=src).get("LocationConstraint")
    assert located == ctx.region, (
        f"GetBucketLocation through the {foreign!r} endpoint must still report the bucket's own "
        f"region {ctx.region!r}; it reported {located!r}"
    )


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
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
