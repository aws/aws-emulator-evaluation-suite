"""s3-inventory-is-enabled-round-trips-as-a-boolean."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-inventory-is-enabled-round-trips-as-a-boolean"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """IsEnabled must deserialize to a real bool on both a True and a False configuration.

    `bool("false")` is True, so a target that leaves it as the serialized text would read a
    disabled configuration as enabled on exactly the state a single-configuration check cannot see.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    base = {
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Destination": {"S3BucketDestination": {
            "Bucket": f"arn:aws:s3:::{dest}", "Format": "CSV"}},
    }

    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Enabled", InventoryConfiguration=dict(base, Id="Enabled", IsEnabled=True))
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Disabled", InventoryConfiguration=dict(base, Id="Disabled", IsEnabled=False))

    by_id = _configs_by_id(s3, src)
    assert sorted(by_id) == ["Disabled", "Enabled"], (
        f"the bucket must carry exactly the two configurations written; it reports {sorted(by_id)!r}"
    )

    on = by_id["Enabled"]["IsEnabled"]
    assert on is True, (
        f"IsEnabled must deserialize to the bool True, not {on!r} of type "
        f"{type(on).__name__!r} — the XML text 'true' is truthy and so hides the defect"
    )
    off = by_id["Disabled"]["IsEnabled"]
    assert off is False, (
        f"IsEnabled must deserialize to the bool False, not {off!r} of type "
        f"{type(off).__name__!r} — the string 'false' is TRUTHY, so a disabled configuration would "
        f"read as enabled"
    )

    # The single-document read has to agree with the list, or the two paths disagree about the type.
    solo = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Disabled")["InventoryConfiguration"]["IsEnabled"]
    assert solo is False, (
        f"GetBucketInventoryConfiguration reports IsEnabled={solo!r} for the disabled "
        f"configuration while the list reports {off!r} — two code paths, one document"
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
