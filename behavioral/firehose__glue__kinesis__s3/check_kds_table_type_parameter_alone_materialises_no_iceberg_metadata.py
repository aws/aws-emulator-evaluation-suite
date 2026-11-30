"""kds-table-type-parameter-alone-materialises-no-iceberg-metadata."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-table-type-parameter-alone-materialises-no-iceberg-metadata"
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
    """A fresh Glue database. `unique_name` yields prefix + 12 hex, so an underscore prefix keeps
    the whole name inside Glue's lowercase-alphanumeric-and-underscore charset."""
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


@tags("axis:happy-path", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Glue's two Iceberg markers are not interchangeable: only OpenTableFormatInput.IcebergInput
    materialises a table. Parameters['table_type']='ICEBERG' plus the Hive-Iceberg SerDe triple
    labels the catalog row but writes no metadata_location and no object to S3.
    """
    bucket = _mint_bucket(ctx)
    db = _mint_database(ctx)
    glue = ctx.client("glue")

    # The differential barrier: the OTHER route, same bucket, same run. Created FIRST so the
    # absence below is measured on a bucket that has already proven it can be written to.
    control = _mint_table(ctx, db, bucket, "iceberg_input_control", "iceberg-input")
    control_params = glue.get_table(DatabaseName=db, Name=control)["Table"]["Parameters"]
    control_key = control_params["metadata_location"][len(f"s3://{bucket}/"):]
    _poll(lambda: _keys(ctx, bucket, f"iceberg/{control}/metadata/"),
          lambda got: control_key in got,
          timeout_s=60.0, interval_s=2.0,
          description="the control route wrote its metadata object")

    table = _mint_table(ctx, db, bucket, "table_type_param_route", "table-type-parameter")
    described = glue.get_table(DatabaseName=db, Name=table)["Table"]
    params = described.get("Parameters") or {}
    assert params.get("table_type") == "ICEBERG", (
        f"the label the caller DID set is missing: Parameters={params!r}"
    )
    assert "metadata_location" not in params, (
        f"Parameters['table_type'] alone produced a metadata_location "
        f"{params.get('metadata_location')!r} — this route only labels the row, it does not "
        f"materialise a table"
    )
    assert described["StorageDescriptor"]["SerdeInfo"]["SerializationLibrary"] == (
        "org.apache.iceberg.mr.hive.HiveIcebergSerDe"), (
        f"the Hive-Iceberg SerDe did not round-trip: "
        f"{described['StorageDescriptor'].get('SerdeInfo')!r}"
    )

    written = _keys(ctx, bucket, f"iceberg/{table}/")
    assert written == [], (
        f"the parameter route wrote {written!r} under iceberg/{table}/; it must write nothing, "
        f"while the control route wrote {control_key!r} to the same bucket in the same run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
