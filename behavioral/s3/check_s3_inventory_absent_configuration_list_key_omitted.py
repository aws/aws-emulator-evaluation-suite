"""s3-inventory-absent-configuration-list-key-omitted."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-absent-configuration-list-key-omitted"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBucketInventoryConfigurations on an unconfigured bucket omits the list key entirely.

    A bucket with no configuration must OMIT `InventoryConfigurationList`, not return it empty,
    while a sibling bucket with one configuration must carry the member.
    """
    s3 = ctx.client("s3")

    bare = _new_bucket(ctx, s3, "sim2real-scn-inv-bare-")
    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    configured = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")

    # The barrier FIRST: without a bucket that does return the key, "the key is absent" also passes
    # against an emulator whose ListBucketInventoryConfigurations returns nothing for anything.
    s3.put_bucket_inventory_configuration(
        Bucket=configured, Id="Present",
        InventoryConfiguration={
            "Id": "Present",
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Destination": {"S3BucketDestination": {
                "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
        },
    )

    with_cfg = s3.list_bucket_inventory_configurations(Bucket=configured)
    present = with_cfg.get("InventoryConfigurationList")
    assert isinstance(present, list) and [c["Id"] for c in present] == ["Present"], (
        f"the configured bucket must report exactly one configuration named 'Present'; "
        f"InventoryConfigurationList came back {present!r}"
    )

    without = s3.list_bucket_inventory_configurations(Bucket=bare)
    body = {k: v for k, v in without.items() if k != "ResponseMetadata"}
    assert "InventoryConfigurationList" not in body, (
        f"an unconfigured bucket must OMIT InventoryConfigurationList, not return it empty; the "
        f"response body was {body!r}. An emulator that returns [] here has changed the shape a "
        f"caller tests for absence with"
    )
    assert body.get("IsTruncated") is False, (
        f"the unconfigured response must still carry IsTruncated=False; body was {body!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises.

    Versions matter even on a bucket this check never versioned: a non-empty bucket makes
    delete_bucket fail with BucketNotEmpty.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
