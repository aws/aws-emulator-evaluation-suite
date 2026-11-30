"""metadata-inventory-table-state-outside-enabled-disabled-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-inventory-table-state-outside-enabled-disabled-rejected"
GROUP = "metadata-inventory-table"
SERVICES = ["s3"]

_GONE = ("MetadataConfigurationNotFound", "NoSuchBucket")


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _result(s3, bucket: str) -> dict:
    out = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return out["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _wait_for(read, done, what: str, ctx, *, floor_s: float = 20.0) -> dict:
    """Read until ``done(value)``; the window is what the check's budget leaves, at least floor_s."""
    deadline = time.monotonic() + max(floor_s, _time_left(ctx) - 60.0)
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_metadata(s3, tables, bucket: str) -> None:
    """Delete the bucket's metadata configuration, then the tables and namespace it left behind."""
    try:
        dest = _result(s3, bucket)["DestinationResult"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return
        raise
    try:
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _GONE:
            raise
    arn, namespace = dest.get("TableBucketArn"), dest.get("TableNamespace")
    if not arn or not namespace:
        raise AssertionError(f"metadata destination named no table bucket or namespace: {dest!r}")
    try:
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=arn, namespace=namespace
        ):
            for table in page.get("tables", []):
                tables.delete_table(tableBucketARN=arn, namespace=namespace, name=table["name"])
        tables.delete_namespace(tableBucketARN=arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The live inventory table's ConfigurationState accepts only ENABLED or DISABLED: another
    value is refused and changes nothing, while ENABLED turns the table on and DISABLED off again.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataInventoryTableConfiguration.html
    """
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-mdinv-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
            "InventoryTableConfiguration": {"ConfigurationState": "DISABLED"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_metadata(s3, tables, b))
    # The inventory table cannot be changed while the journal table is still being created.
    _wait_for(
        lambda: _result(s3, bucket),
        lambda r: r.get("JournalTableConfigurationResult", {}).get("TableStatus") == "ACTIVE",
        "the journal table reaching ACTIVE", ctx,
    )

    got = _refusal(lambda: s3.update_bucket_metadata_inventory_table_configuration(
        Bucket=bucket, InventoryTableConfiguration={"ConfigurationState": "PAUSED"}))
    assert got == ("InvalidRequest", "Request invalid"), (
        f"ConfigurationState PAUSED was answered {got!r}"
    )
    held = _result(s3, bucket).get("InventoryTableConfigurationResult", {})
    assert held.get("ConfigurationState") == "DISABLED", (
        f"the refused update changed the inventory table to {held!r}"
    )

    s3.update_bucket_metadata_inventory_table_configuration(
        Bucket=bucket, InventoryTableConfiguration={"ConfigurationState": "ENABLED"})
    on = _wait_for(
        lambda: _result(s3, bucket).get("InventoryTableConfigurationResult", {}),
        lambda inv: bool(inv.get("TableArn")),
        "the enabled inventory table being created", ctx,
    )
    assert on.get("ConfigurationState") == "ENABLED", (
        f"after ENABLED the inventory table reads state {on.get('ConfigurationState')!r}"
    )
    assert "Error" not in on, f"the enabled inventory table reports an error: {on.get('Error')!r}"

    s3.update_bucket_metadata_inventory_table_configuration(
        Bucket=bucket, InventoryTableConfiguration={"ConfigurationState": "DISABLED"})
    off = _wait_for(
        lambda: _result(s3, bucket).get("InventoryTableConfigurationResult", {}),
        lambda inv: inv.get("ConfigurationState") == "DISABLED",
        "the inventory table reading DISABLED", ctx,
    )
    assert off["ConfigurationState"] == "DISABLED", f"after DISABLED read {off!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
