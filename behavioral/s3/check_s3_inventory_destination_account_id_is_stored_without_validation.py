"""s3-inventory-destination-account-id-is-stored-without-validation."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-inventory-destination-account-id-is-stored-without-validation"
GROUP = "inventory-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutBucketInventoryConfiguration's destination AccountId is an opaque string S3 never checks
    against the bucket's real owner: a short or non-numeric value round-trips unchanged."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-inv-")
    dest_arn = f"arn:aws:s3:::{bucket}"
    values = {"Short": "123", "Letters": "abcdefghijkl", "Dashed": "1111-2222-3333"}
    base = {
        "IsEnabled": True,
        "IncludedObjectVersions": "Current",
        "Schedule": {"Frequency": "Daily"},
        "Filter": {"Prefix": "inventory-data"},
    }

    for cfg_id, acct in values.items():
        s3.put_bucket_inventory_configuration(
            Bucket=bucket, Id=cfg_id,
            InventoryConfiguration=dict(
                base, Id=cfg_id,
                Destination={"S3BucketDestination": {
                    "AccountId": acct, "Bucket": dest_arn, "Format": "CSV"}}))

    by_id = _configs_by_id(s3, bucket)
    got = {cfg_id: by_id[cfg_id]["Destination"]["S3BucketDestination"].get("AccountId")
           for cfg_id in values}
    assert got == values, (
        f"every AccountId must be accepted and read back exactly as written — the member is an "
        f"opaque string to S3, never checked against the bucket's real owner; wrote {values!r}, "
        f"read {got!r}"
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
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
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
