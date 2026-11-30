"""metadata-inventory-table-enabled-without-encryption-is-sse-s3."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-inventory-table-enabled-without-encryption-is-sse-s3"
GROUP = "metadata-tables"
SERVICES = ["s3"]


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


def _drop_metadata(s3, tables, bucket: str) -> None:
    """Delete the metadata configuration, then the tables and namespace it leaves behind in the
    AWS managed table bucket, which deleting the configuration keeps."""
    try:
        destination = _metadata(s3, bucket)["DestinationResult"]
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "MetadataConfigurationNotFound":
            raise
        return
    arn, namespace = destination["TableBucketArn"], destination["TableNamespace"]
    try:
        for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=arn, namespace=namespace
        ):
            for table in page.get("tables", []):
                tables.delete_table(tableBucketARN=arn, namespace=namespace, name=table["name"])
        tables.delete_namespace(tableBucketARN=arn, namespace=namespace)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NotFoundException":
            raise


def _metadata(s3, bucket: str) -> dict:
    return s3.get_bucket_metadata_configuration(Bucket=bucket)[
        "GetBucketMetadataConfigurationResult"
    ]["MetadataConfigurationResult"]


def _until(probe, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An inventory table enabled through UpdateBucketMetadataInventoryTableConfiguration with no
    EncryptionConfiguration is created encrypted with SSE-S3 (AES256) and no KMS key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataInventoryTableConfiguration.html
    """
    s3 = ctx.client("s3")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-mdinv-")
    params: dict = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.create_bucket_metadata_configuration(
        Bucket=bucket,
        MetadataConfiguration={
            "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
            "InventoryTableConfiguration": {"ConfigurationState": "DISABLED"},
        },
    )
    ctx.on_cleanup(lambda b=bucket: _drop_metadata(s3, tables, b))
    budget = max(30.0, min(240.0, ctx.time_left() / 3))
    first = _until(
        lambda: _metadata(s3, bucket),
        lambda r: r.get("JournalTableConfigurationResult", {}).get("TableStatus") == "ACTIVE"
        and bool(r.get("DestinationResult", {}).get("TableNamespace")),
        budget,
        "an ACTIVE journal table",
    )
    destination = first["DestinationResult"]
    table_bucket_arn = destination["TableBucketArn"]
    namespace = destination["TableNamespace"]
    assert first.get("InventoryTableConfigurationResult", {}).get("ConfigurationState") == (
        "DISABLED"
    ), f"the inventory table started as {first.get('InventoryTableConfigurationResult')!r}"

    s3.update_bucket_metadata_inventory_table_configuration(
        Bucket=bucket, InventoryTableConfiguration={"ConfigurationState": "ENABLED"}
    )
    inventory = _until(
        lambda: _metadata(s3, bucket).get("InventoryTableConfigurationResult", {}),
        lambda r: bool(r.get("TableArn")) and bool(r.get("TableName")),
        budget,
        "an inventory table in the destination",
    )
    assert inventory.get("ConfigurationState") == "ENABLED", (
        f"the inventory configuration reads {inventory.get('ConfigurationState')!r}, not ENABLED"
    )

    encryption = tables.get_table_encryption(
        tableBucketARN=table_bucket_arn, namespace=namespace, name=inventory["TableName"]
    )["encryptionConfiguration"]
    assert encryption.get("sseAlgorithm") == "AES256", (
        f"the inventory table is encrypted with {encryption.get('sseAlgorithm')!r}, expected AES256"
    )
    assert "kmsKeyArn" not in encryption, (
        f"an SSE-S3 inventory table carries a KMS key field: {sorted(encryption)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
