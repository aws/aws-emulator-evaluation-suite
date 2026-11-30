"""s3-inventory-omitted-destination-prefix-stays-absent."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-inventory-omitted-destination-prefix-stays-absent"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

_BASE = {
    "IsEnabled": True,
    "IncludedObjectVersions": "Current",
    "Schedule": {"Frequency": "Daily"},
    "Filter": {"Prefix": "inventory-data"},
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A re-Put that omits Destination.S3BucketDestination.Prefix clears a previously set one.

    Replacement is scoped to the id written: an untouched sibling configuration keeps its own
    destination prefix throughout.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Sibling",
        InventoryConfiguration=dict(
            _BASE, Id="Sibling",
            Destination={"S3BucketDestination": {
                "Bucket": dest_arn, "Format": "CSV", "Prefix": "sibling-reports/"}}),
    )
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Subject",
        InventoryConfiguration=dict(
            _BASE, Id="Subject",
            Destination={"S3BucketDestination": {
                "Bucket": dest_arn, "Format": "CSV", "Prefix": "subject-reports/"}}),
    )
    first = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Subject")["InventoryConfiguration"]["Destination"]["S3BucketDestination"]
    assert first.get("Prefix") == "subject-reports/", (
        f"setup must land the destination prefix before it can be shown to disappear; the first "
        f"write read back as {first!r}"
    )

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Subject",
        InventoryConfiguration=dict(
            _BASE, Id="Subject",
            Destination={"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}}),
    )
    second = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Subject")["InventoryConfiguration"]["Destination"]["S3BucketDestination"]
    assert "Prefix" not in second, (
        f"a re-Put that omits the destination prefix must clear a previously set one, not retain "
        f"it: the configuration now reads {second!r}. A merge means a caller can never widen an "
        f"inventory report back to its destination bucket's root"
    )
    assert second["Bucket"] == dest_arn, (
        f"the destination bucket ARN must still round-trip verbatim after the replacement; got "
        f"{second!r}"
    )

    sibling = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Sibling")["InventoryConfiguration"]["Destination"]["S3BucketDestination"]
    assert sibling.get("Prefix") == "sibling-reports/", (
        f"replacement must be scoped to the id written: the untouched sibling must keep its own "
        f"destination prefix, but it now reads {sibling!r}"
    )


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
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
