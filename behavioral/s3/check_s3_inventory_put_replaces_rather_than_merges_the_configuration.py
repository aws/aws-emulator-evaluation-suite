"""s3-inventory-put-replaces-rather-than-merges-the-configuration."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-put-replaces-rather-than-merges-the-configuration"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A replacing Put drops the members it omits, and List and Get agree on the result: neither
    route may keep serving a copy of the document the other has already moved past.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"
    core = {
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
    }

    # The sibling: written once, never touched again, and read back through both routes at the end.
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Sibling",
        InventoryConfiguration=dict(core, Id="Sibling", Filter={"Prefix": "sibling/"}))

    rich = dict(core, Id="Subject",
                Filter={"Prefix": "inventory-data"},
                OptionalFields=["Size", "LastModifiedDate"])
    s3.put_bucket_inventory_configuration(Bucket=src, Id="Subject", InventoryConfiguration=rich)
    first = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Subject")["InventoryConfiguration"]
    assert first.get("Filter") == {"Prefix": "inventory-data"} \
        and first.get("OptionalFields") == ["Size", "LastModifiedDate"], (
        f"setup must land both optional members before they can be shown to disappear; the first "
        f"write read back as {first!r}"
    )

    # The second write drops Filter and OptionalFields and changes nothing else.
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Subject", InventoryConfiguration=dict(core, Id="Subject"))

    listed = _configs_by_id(s3, src)
    assert sorted(listed) == ["Sibling", "Subject"], (
        f"the bucket must still carry exactly ['Sibling', 'Subject']; it reports {sorted(listed)!r}"
    )

    subject = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Subject")["InventoryConfiguration"]
    assert listed["Subject"] == subject, (
        f"List and Get must agree on the replaced document: the list entry reads {listed['Subject']!r} "
        f"while Get reads {subject!r}. A replace that updates one route's store and not the other's "
        f"index leaves a caller who lists configurations seeing a filter the document no longer has"
    )
    assert "Filter" not in subject and "OptionalFields" not in subject, (
        f"a Put that omits Filter and OptionalFields must REPLACE the stored document, leaving "
        f"neither behind; the configuration now reads {subject!r}. A merge means the caller cannot "
        f"ever widen a configuration back to the whole bucket"
    )

    sibling = s3.get_bucket_inventory_configuration(
        Bucket=src, Id="Sibling")["InventoryConfiguration"]
    assert listed["Sibling"] == sibling, (
        f"List and Get must agree on the untouched sibling too: the list entry reads "
        f"{listed['Sibling']!r} while Get reads {sibling!r}"
    )
    assert sibling.get("Filter") == {"Prefix": "sibling/"}, (
        f"replacement must be scoped to the id written: the untouched sibling must keep its filter "
        f"in both routes, but it now reads {sibling!r}"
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
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    from botocore.exceptions import ClientError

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
