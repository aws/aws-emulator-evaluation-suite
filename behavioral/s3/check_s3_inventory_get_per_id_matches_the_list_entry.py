"""s3-inventory-get-per-id-matches-the-list-entry."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-get-per-id-matches-the-list-entry"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

#: Three configurations that differ in which OPTIONAL members they carry, so a per-Id read that
#: reconstructs a document from a template instead of returning what was stored diverges on at
#: least one of them.
_SHAPES = {
    "Bare": {},
    "Filtered": {"Filter": {"Prefix": "inventory-data"}},
    "Rich": {"Filter": {"Prefix": "logs/"}, "OptionalFields": ["Size", "ETag"]},
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketInventoryConfiguration for each Id returns exactly the document
    ListBucketInventoryConfigurations returns for that Id, across configurations with different optional
    members."""
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"

    for cfg_id, extra in _SHAPES.items():
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id=cfg_id,
            InventoryConfiguration=dict(
                {
                    "Id": cfg_id,
                    "IsEnabled": True,
                    "IncludedObjectVersions": "Current",
                    "Schedule": {"Frequency": "Daily"},
                    "Destination": {"S3BucketDestination": {
                        "Bucket": dest_arn, "Format": "CSV"}},
                },
                **extra),
        )

    listed = _configs_by_id(s3, src)
    # Cardinality BEFORE the loop: an empty mapping would make every comparison below vacuous.
    assert sorted(listed) == sorted(_SHAPES), (
        f"the list must report exactly {sorted(_SHAPES)!r}; it reported {sorted(listed)!r}"
    )

    fetched = {
        cfg_id: s3.get_bucket_inventory_configuration(
            Bucket=src, Id=cfg_id)["InventoryConfiguration"]
        for cfg_id in sorted(_SHAPES)
    }
    assert sorted(fetched) == sorted(listed), (
        f"N per-Id reads resolved {sorted(fetched)!r} while the single list call resolved "
        f"{sorted(listed)!r}"
    )
    for cfg_id in sorted(_SHAPES):
        assert fetched[cfg_id] == listed[cfg_id], (
            f"the per-Id read of {cfg_id!r} returned {fetched[cfg_id]!r} but the list entry for the "
            f"same configuration is {listed[cfg_id]!r} — two routes to one document must agree, "
            f"including on which optional members are present"
        )


def _configs_by_id(s3, bucket: str) -> dict[str, dict]:
    """Every inventory configuration keyed by Id, following ContinuationToken (100 per page)."""
    out: dict[str, dict] = {}
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_inventory_configurations(**kwargs)
        for cfg in resp.get("InventoryConfigurationList") or []:
            out[cfg["Id"]] = cfg
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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
