"""kds-iceberg-input-mints-a-metadata-json-and-a-metadata-location."""

from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-iceberg-input-mints-a-metadata-json-and-a-metadata-location"
GROUP = "iceberg-table-marker"
SERVICES = ["glue", "s3"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated: an Iceberg delivery writes many small objects."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh Iceberg sink bucket.

    The delete is registered before the emptier because on_cleanup is LIFO and a non-empty
    bucket cannot be deleted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _delete() -> None:
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise RuntimeError(f"delete_bucket {bucket}: {exc}") from exc

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise RuntimeError(f"emptying {bucket}: {exc}") from exc

    ctx.on_cleanup(_delete)
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    return bucket


def _mint_database(ctx) -> str:
    """A fresh Glue database; the underscore prefix keeps the name inside Glue's charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(lambda: glue.delete_database(Name=db))
    glue.create_database(DatabaseInput={"Name": db})
    return db


#: The table's three columns.
_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str, marker: str) -> str:
    """A Glue table under `db`, marked Iceberg by `marker`: "iceberg-input" (IcebergInput, mints
    real metadata), "table-type-parameter" (table_type=ICEBERG, only labels the row) or "none".
    """
    glue = ctx.client("glue")
    table_input = {"Name": table, "TableType": "EXTERNAL_TABLE",
                   "StorageDescriptor": {"Columns": list(_COLUMNS),
                                         "Location": f"s3://{bucket}/iceberg/{table}/"}}
    kwargs = {"DatabaseName": db, "TableInput": table_input}
    if marker == "iceberg-input":
        kwargs["OpenTableFormatInput"] = {"IcebergInput": {"MetadataOperation": "CREATE",
                                                          "Version": "2"}}
    elif marker == "table-type-parameter":
        table_input["Parameters"] = {"table_type": "ICEBERG", "format": "parquet"}
        table_input["StorageDescriptor"].update({
            "InputFormat": "org.apache.iceberg.mr.hive.HiveIcebergInputFormat",
            "OutputFormat": "org.apache.iceberg.mr.hive.HiveIcebergOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.iceberg.mr.hive.HiveIcebergSerDe"}})
    ctx.on_cleanup(lambda: glue.delete_table(DatabaseName=db, Name=table))
    glue.create_table(**kwargs)
    return table


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Glue CreateTable with IcebergInput back-fills table_type=ICEBERG and a metadata_location under
    the table Location, and writes a format-version-2 metadata.json there with no snapshots.
    """
    bucket = _mint_bucket(ctx)
    db = _mint_database(ctx)
    table = _mint_table(ctx, db, bucket, "iceberg_input_route", "iceberg-input")

    described = ctx.client("glue").get_table(DatabaseName=db, Name=table)["Table"]
    params = described.get("Parameters") or {}
    assert params.get("table_type") == "ICEBERG", (
        f"Glue reports Parameters['table_type']={params.get('table_type')!r} for a table created "
        f"through OpenTableFormatInput.IcebergInput; the marker must be back-filled to 'ICEBERG' "
        f"even though the caller never sent it. Full Parameters: {params!r}"
    )
    location = params.get("metadata_location") or ""
    prefix = f"s3://{bucket}/iceberg/{table}/"
    assert location.startswith(prefix), (
        f"metadata_location is {location!r}, which is not under the table's declared Location "
        f"{prefix!r} — the pointer and the storage descriptor disagree"
    )
    assert location.endswith(".metadata.json"), (
        f"metadata_location {location!r} does not name a .metadata.json object"
    )

    key = location[len(f"s3://{bucket}/"):]
    landed = _poll(
        lambda: _keys(ctx, bucket, f"iceberg/{table}/metadata/"),
        lambda got: key in got,
        timeout_s=60.0, interval_s=2.0,
        description=f"the metadata object {key!r} exists in {bucket}")
    assert landed.count(key) == 1, (
        f"expected exactly one metadata object at {key!r}, the metadata/ prefix holds {landed!r}"
    )

    body = ctx.client("s3").get_object(Bucket=bucket, Key=key)["Body"].read()
    metadata = json.loads(body)
    assert metadata["format-version"] == 2, (
        f"the metadata.json reports format-version {metadata.get('format-version')!r}; the "
        f"IcebergInput declared Version '2'"
    )
    assert metadata["location"] == prefix.rstrip("/"), (
        f"the metadata.json's own location is {metadata.get('location')!r}, expected "
        f"{prefix.rstrip('/')!r}"
    )
    columns = [f["name"] for f in metadata["schemas"][0]["fields"]]
    assert columns == [c["Name"] for c in _COLUMNS], (
        f"the Iceberg schema carries columns {columns!r}, the Glue StorageDescriptor declared "
        f"{[c['Name'] for c in _COLUMNS]!r}"
    )
    assert metadata["snapshots"] == [], (
        f"a freshly created Iceberg table already carries snapshots {metadata['snapshots']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
