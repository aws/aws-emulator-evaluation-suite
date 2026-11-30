"""metadata-configuration-journal-result-carries-no-configuration-state."""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-configuration-journal-result-carries-no-configuration-state"
GROUP = "metadata"
SERVICES = ["s3"]


def _make_bucket(ctx, s3) -> str:
    """A fresh tagged general purpose bucket in the run region, deleted at the end."""
    name = ctx.unique_name("sim2real-mdjrnl-")
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_metadata(ctx, s3, bucket: str) -> None:
    """Remove the bucket's metadata configuration, then the tables and namespace it made:
    deleting the configuration alone leaves them in the managed table bucket."""
    try:
        dest = s3.get_bucket_metadata_configuration(Bucket=bucket)[
            "GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]["DestinationResult"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "MetadataConfigurationNotFound":
            return
        raise
    s3.delete_bucket_metadata_configuration(Bucket=bucket)
    tables = ctx.client("s3tables")
    arn, namespace = dest["TableBucketArn"], dest["TableNamespace"]
    try:
        for page in tables.get_paginator("list_tables").paginate(
                tableBucketARN=arn, namespace=namespace):
            for table in page["tables"]:
                tables.delete_table(tableBucketARN=arn, namespace=namespace, name=table["name"])
        tables.delete_namespace(tableBucketARN=arn, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(root, name: str) -> dict:
    """Child element names to text of the first descendant called ``name`` (namespace ignored)."""
    for el in root.iter():
        if _local(el.tag) == name:
            return {_local(c.tag): (c.text or "") for c in el}
    raise AssertionError(f"the response XML has no {name} element")


def _active_raw(s3, bucket: str, budget_s: float) -> bytes:
    """The raw GetBucketMetadataConfiguration body once the journal table is ACTIVE."""
    raw = {}

    def keep(response_dict, **_):
        raw["body"] = response_dict["body"]

    event = "before-parse.s3.GetBucketMetadataConfiguration"
    s3.meta.events.register(event, keep, unique_id=CHECK)
    try:
        deadline = time.monotonic() + budget_s
        while True:
            result = s3.get_bucket_metadata_configuration(Bucket=bucket)[
                "GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]
            status = result["JournalTableConfigurationResult"]["TableStatus"]
            if status == "ACTIVE":
                return raw["body"]
            if status == "FAILED" or time.monotonic() > deadline:
                raise AssertionError(f"the journal table did not become ACTIVE: {result!r}")
            time.sleep(2)
    finally:
        s3.meta.events.unregister(event, unique_id=CHECK)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketMetadataConfiguration reports a ConfigurationState for the inventory table but
    none for the journal table, which is always on while the configuration exists.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketMetadataConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    s3.create_bucket_metadata_configuration(Bucket=bucket, MetadataConfiguration={
        "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
        "InventoryTableConfiguration": {"ConfigurationState": "DISABLED"},
    })
    ctx.on_cleanup(lambda b=bucket: _drop_metadata(ctx, s3, b))

    body = _active_raw(s3, bucket, max(30.0, min(600.0, (ctx.time_left() or 300.0) / 2)))
    root = ET.fromstring(body)

    journal = _children(root, "JournalTableConfigurationResult")
    assert "ConfigurationState" not in journal, (
        f"the journal table result carries ConfigurationState: {journal!r}"
    )
    assert journal.get("TableStatus") == "ACTIVE", f"journal result fields: {journal!r}"
    name = journal.get("TableName", "")
    assert re.fullmatch(r"[0-9a-z_]{1,255}", name), (
        f"the journal TableName is not an S3 Tables table name: {name!r}"
    )
    dest = _children(root, "DestinationResult")
    table = ctx.client("s3tables").get_table(
        tableBucketARN=dest["TableBucketArn"], namespace=dest["TableNamespace"], name=name)
    assert table["name"] == name and table["namespace"] == [dest["TableNamespace"]], (
        f"the destination table read back as name {table['name']!r}, namespace "
        f"{table['namespace']!r}; expected {name!r} in {[dest['TableNamespace']]!r}"
    )
    if "TableArn" in journal:
        assert journal["TableArn"] == table["tableARN"], (
            "the journal result's TableArn differs from the ARN the table bucket reports"
        )
    expiration = _children(root, "RecordExpiration")
    assert expiration == {"Expiration": "DISABLED"}, (
        f"the journal RecordExpiration read back as {expiration!r}, expected Expiration DISABLED"
    )

    inventory = _children(root, "InventoryTableConfigurationResult")
    assert inventory.get("ConfigurationState") == "DISABLED", (
        f"the inventory table result's ConfigurationState is not DISABLED: {inventory!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
