"""s3-inventory-delete-removes-the-id-only-from-the-addressed-bucket."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-delete-removes-the-id-only-from-the-addressed-bucket"
GROUP = "inventory-config-delete"
SERVICES = ["s3"]

_ID = "Shared"
_MISSING = ("NoSuchConfiguration", "The specified configuration does not exist.")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Inventory Ids are scoped per bucket: deleting "Shared" on one bucket leaves the same Id on another intact.

    After the delete the addressed bucket answers NoSuchConfiguration while the sibling still returns its
    own document, until it is deleted too.
    """
    s3 = ctx.client("s3")
    dest_arn = f"arn:aws:s3:::{_new_bucket(ctx, s3, 'sim2real-scn-inv-dst-')}"
    docs = {}
    for label in ("a", "b"):
        src = _new_bucket(ctx, s3, f"sim2real-scn-inv-{label}-")
        docs[src] = {
            "Id": _ID,
            "IsEnabled": True,
            "IncludedObjectVersions": "Current",
            "Schedule": {"Frequency": "Daily"},
            "Filter": {"Prefix": f"{label}/"},
            "Destination": {"S3BucketDestination": {"Bucket": dest_arn, "Format": "CSV", "Prefix": label}},
        }
        s3.put_bucket_inventory_configuration(Bucket=src, Id=_ID, InventoryConfiguration=docs[src])
    first, second = list(docs)

    s3.delete_bucket_inventory_configuration(Bucket=first, Id=_ID)
    got = _error(lambda: s3.get_bucket_inventory_configuration(Bucket=first, Id=_ID))
    assert got == _MISSING, f"the addressed bucket must no longer hold {_ID!r}; Get answered {got!r}"
    assert _configuration_ids(s3, first) == [], (
        f"the addressed bucket must list nothing after the delete; got {_configuration_ids(s3, first)!r}"
    )

    kept = s3.get_bucket_inventory_configuration(Bucket=second, Id=_ID)["InventoryConfiguration"]
    assert kept == docs[second], (
        f"the other bucket's {_ID!r} must survive with its own document {docs[second]!r}; got {kept!r}"
    )

    s3.delete_bucket_inventory_configuration(Bucket=second, Id=_ID)
    got = _error(lambda: s3.get_bucket_inventory_configuration(Bucket=second, Id=_ID))
    assert got == _MISSING, f"deleting it on the second bucket must remove it there too; Get answered {got!r}"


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


def _configuration_ids(s3, bucket: str) -> list[str]:
    """Every inventory configuration Id on the bucket, sorted, following ContinuationToken."""
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_inventory_configurations(**kwargs)
        ids += [c["Id"] for c in resp.get("InventoryConfigurationList") or []]
        if not resp.get("IsTruncated"):
            return sorted(ids)
        token = resp["NextContinuationToken"]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Inventory configurations are bucket sub-resources and go with the bucket.
    """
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
