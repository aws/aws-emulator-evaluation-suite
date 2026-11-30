"""s3-inventory-optional-fields-omission-stays-absent."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-optional-fields-omission-stays-absent"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

#: Two of the members S3 will add to each inventory row on request. Order is asserted, not sorted:
#: `OptionalFields` is a list and the service preserves the order it was given, so normalising it
#: here would hide an emulator that re-orders a list-of-strings.
_OPTIONAL = ["Size", "LastModifiedDate", "StorageClass"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An inventory configuration sent without OptionalFields reads back without the key, while a
    sibling that declared OptionalFields reads them back as the same ordered list."""
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    base = {
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Destination": {"S3BucketDestination": {
            "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
    }

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="NoOptionalFields",
        InventoryConfiguration=dict(base, Id="NoOptionalFields"))
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="WithOptionalFields",
        InventoryConfiguration=dict(base, Id="WithOptionalFields", OptionalFields=list(_OPTIONAL)))

    by_id = _configs_by_id(s3, src)
    assert sorted(by_id) == ["NoOptionalFields", "WithOptionalFields"], (
        f"the bucket must carry exactly the two configurations written; it reports {sorted(by_id)!r}"
    )

    bare = by_id["NoOptionalFields"]
    assert "OptionalFields" not in bare, (
        f"a configuration that declared no OptionalFields must not report the member at all; the "
        f"document came back {bare!r}. `[]` and absent are different answers to 'which extra "
        f"columns will the report carry'"
    )

    declared = by_id["WithOptionalFields"].get("OptionalFields")
    assert declared == _OPTIONAL, (
        f"OptionalFields must round-trip as the ordered list {_OPTIONAL!r}; got {declared!r} — "
        f"without this the absence above is satisfied by an emulator that drops the member always"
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
