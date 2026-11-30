"""s3-inventory-repeated-put-of-one-id-does-not-grow-the-list."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-repeated-put-of-one-id-does-not-grow-the-list"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

_ROUNDS = 3


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting one inventory configuration Id converges: the list keeps one entry per Id beside a
    sibling, and the stored document is identical each round and equal to what was written.
    """
    s3 = ctx.client("s3")

    dest = _new_bucket(ctx, s3, "sim2real-scn-inv-dst-")
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    dest_arn = f"arn:aws:s3:::{dest}"
    doc = {
        "Id": "Repeated",
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Filter": {"Prefix": "inventory-data"},
        "OptionalFields": ["Size"],
        "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV"}},
    }
    s3.put_bucket_inventory_configuration(
        Bucket=src, Id="Sibling",
        InventoryConfiguration=dict(doc, Id="Sibling", Filter={"Prefix": "sibling/"}))

    seen: list[dict] = []
    for _ in range(_ROUNDS):
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id="Repeated", InventoryConfiguration=doc)
        by_id = _configs_by_id(s3, src)
        assert sorted(by_id) == ["Repeated", "Sibling"], (
            f"after a repeated put the bucket must still hold exactly ['Repeated', 'Sibling']; it "
            f"holds {sorted(by_id)!r} — an implementation that appends instead of keying on the id "
            f"makes the enumeration's answer arbitrary"
        )
        seen.append(by_id["Repeated"])

    assert len(seen) == _ROUNDS, (
        f"the loop must have observed the configuration once per round; it observed {len(seen)}"
    )
    assert all(doc_read == seen[0] for doc_read in seen), (
        f"the stored document must be identical after every re-put; the {_ROUNDS} reads were {seen!r}"
    )
    assert seen[0].get("Filter") == {"Prefix": "inventory-data"}, (
        f"convergence must be to the document that was written, not to an empty one; the converged "
        f"read is {seen[0]!r}"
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
