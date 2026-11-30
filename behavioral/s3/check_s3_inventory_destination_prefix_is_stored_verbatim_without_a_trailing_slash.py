"""s3-inventory-destination-prefix-is-stored-verbatim-without-a-trailing-slash."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-inventory-destination-prefix-is-stored-verbatim-without-a-trailing-slash"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]

#: Destination prefixes that differ only by a trailing slash or a nested segment.
_PREFIXES = {"Bare": "reports", "Slashed": "reports/", "Nested": "reports/daily"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A destination Prefix reads back exactly as written: "reports" gains no slash and "reports/" keeps it.

    Selecting configurations by destination prefix compares these strings, so Get and List must both
    return each one verbatim and keep the three configurations distinct.
    """
    s3 = ctx.client("s3")
    dest_arn = f"arn:aws:s3:::{_new_bucket(ctx, s3, 'sim2real-scn-inv-dst-')}"
    src = _new_bucket(ctx, s3, "sim2real-scn-inv-src-")
    for cfg_id, prefix in _PREFIXES.items():
        s3.put_bucket_inventory_configuration(
            Bucket=src, Id=cfg_id,
            InventoryConfiguration={
                "Id": cfg_id,
                "IsEnabled": True,
                "IncludedObjectVersions": "Current",
                "Schedule": {"Frequency": "Daily"},
                "Destination": {"S3BucketDestination": {
                    "Bucket": dest_arn, "Format": "CSV", "Prefix": prefix}},
            })

    got = {
        cfg_id: s3.get_bucket_inventory_configuration(Bucket=src, Id=cfg_id)[
            "InventoryConfiguration"]["Destination"]["S3BucketDestination"].get("Prefix")
        for cfg_id in _PREFIXES
    }
    assert got == _PREFIXES, f"GetBucketInventoryConfiguration must return each Prefix verbatim {_PREFIXES!r}; got {got!r}"

    listed = {
        c["Id"]: c["Destination"]["S3BucketDestination"].get("Prefix")
        for c in s3.list_bucket_inventory_configurations(Bucket=src).get("InventoryConfigurationList") or []
    }
    assert listed == _PREFIXES, (
        f"ListBucketInventoryConfigurations must list the three configurations with their prefixes "
        f"verbatim {_PREFIXES!r}; got {listed!r}"
    )
    assert _configuration_ids(s3, src) == sorted(_PREFIXES), (
        f"three Ids were written, so three must be listed; got {_configuration_ids(s3, src)!r}"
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
