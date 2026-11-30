"""s3-inventory-source-filter-prefix-is-not-the-destination-prefix."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-inventory-source-filter-prefix-is-not-the-destination-prefix"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Filter.Prefix and Destination.Prefix are independent members that never substitute for each other.

    Two configurations on one bucket set the two members in opposite directions, so an
    implementation that conflates them fails on one of the pair whichever way it conflates.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"

    # Arm 1: source filter set, destination prefix omitted.
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="SourceSideOnly",
        InventoryConfiguration={
            "Id": "SourceSideOnly",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Filter": {"Prefix": "inventory-data"},
            "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
        },
    )
    # Arm 2: the mirror image — destination prefix set, no source filter at all.
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="DestSideOnly",
        InventoryConfiguration={
            "Id": "DestSideOnly",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Destination": {"S3BucketDestination": {
                "Bucket": dest_arn, "Format": "CSV", "Prefix": "delivered/"}},
        },
    )

    by_id = _configs_by_id(s3, src)
    assert sorted(by_id) == ["DestSideOnly", "SourceSideOnly"], (
        f"the bucket must carry exactly the two configurations written; it reports {sorted(by_id)!r}"
    )

    source_side = by_id["SourceSideOnly"]
    assert source_side.get("Filter") == {"Prefix": "inventory-data"}, (
        f"the source-side filter must round-trip as exactly {{'Prefix': 'inventory-data'}}; got "
        f"{source_side.get('Filter')!r}"
    )
    assert "Prefix" not in source_side["Destination"]["S3BucketDestination"], (
        f"a source-side Filter.Prefix must not appear as a DESTINATION prefix; the destination came "
        f"back {source_side['Destination']['S3BucketDestination']!r}"
    )

    dest_side = by_id["DestSideOnly"]
    assert "Filter" not in dest_side, (
        f"a configuration written with no Filter must not grow one from its destination prefix; the "
        f"document came back {dest_side!r}. An emulator that synthesises Filter here silently "
        f"narrows which objects the report would cover"
    )
    assert dest_side["Destination"]["S3BucketDestination"].get("Prefix") == "delivered/", (
        f"the destination-side prefix must round-trip as 'delivered/'; got "
        f"{dest_side['Destination']['S3BucketDestination']!r}"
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
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
