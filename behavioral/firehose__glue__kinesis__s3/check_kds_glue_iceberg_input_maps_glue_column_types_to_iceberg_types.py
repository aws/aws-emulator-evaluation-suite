"""kds-glue-iceberg-input-maps-glue-column-types-to-iceberg-types."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kds-glue-iceberg-input-maps-glue-column-types-to-iceberg-types"
GROUP = "glue-iceberg-table"
SERVICES = ["glue", "s3"]


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it, or raise at the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated."""
    s3 = ctx.client("s3")
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _mint_bucket(ctx) -> str:
    """A fresh sink bucket, emptied before deletion at cleanup.

    on_cleanup is LIFO, so the delete is registered before the emptier.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kds-")

    def _empty() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_empty)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region that refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _mint_database(ctx) -> str:
    """A fresh Glue database; the underscore prefix keeps the name in Glue's allowed charset."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_kds_")
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    return db


_COLUMNS = [{"Name": "id", "Type": "string"},
            {"Name": "data", "Type": "string"},
            {"Name": "timestamp", "Type": "timestamp"}]


def _mint_table(ctx, db: str, bucket: str, table: str) -> str:
    """A Glue table under db created through OpenTableFormatInput.IcebergInput."""
    glue = ctx.client("glue")
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": table, "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Columns": list(_COLUMNS),
                                          "Location": f"s3://{bucket}/iceberg/{table}/"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    return table


def _iceberg_config(role_arn: str, bucket: str, db: str, table: str, catalog_arn: str) -> dict:
    """An IcebergDestinationConfiguration with nothing defaulted."""
    return {
        "RoleARN": role_arn,
        "CatalogConfiguration": {"CatalogARN": catalog_arn},
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": db, "DestinationTableName": table}],
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "errors/"},
    }


def _catalog_arn(ctx) -> str:
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"


#: Glue (Hive) column types and the Iceberg primitive each maps to.
_TYPED_COLUMNS = [("c_string", "string", "string"), ("c_int", "int", "int"),
                  ("c_bigint", "bigint", "long"), ("c_float", "float", "float"),
                  ("c_double", "double", "double"), ("c_boolean", "boolean", "boolean"),
                  ("c_date", "date", "date")]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTable with IcebergInput translates each Glue column type into its Iceberg primitive in
    the metadata.json it writes (bigint becomes long), keeping the declared column order.
    """
    bucket = _mint_bucket(ctx)
    db = _mint_database(ctx)
    glue = ctx.client("glue")
    table = "typed_columns"
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": table, "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {
                        "Columns": [{"Name": n, "Type": t} for n, t, _ in _TYPED_COLUMNS],
                        "Location": f"s3://{bucket}/iceberg/{table}/"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    # Glue's TagResource does not accept a table/ ARN (InvalidInputException); the table is
    # reachable for cleanup through its already-tagged parent database.

    described = glue.get_table(DatabaseName=db, Name=table)["Table"]
    key = described["Parameters"]["metadata_location"][len(f"s3://{bucket}/"):]
    _poll(lambda: _keys(ctx, bucket, f"iceberg/{table}/metadata/"),
          lambda got: key in got, timeout_s=60.0, interval_s=2.0,
          description=f"the metadata object {key!r} landed")
    metadata = json.loads(ctx.client("s3").get_object(Bucket=bucket, Key=key)["Body"].read())

    fields = [(f["name"], f["type"]) for f in metadata["schemas"][0]["fields"]]
    want = [(n, iceberg) for n, _, iceberg in _TYPED_COLUMNS]
    assert fields == want, f"the Iceberg schema is {fields!r}, expected {want!r}"
    catalog = [(c["Name"], c["Type"]) for c in described["StorageDescriptor"]["Columns"]]
    assert catalog == [(n, t) for n, t, _ in _TYPED_COLUMNS], (
        f"GetTable reports the Glue columns {catalog!r}; the catalog keeps the Glue type names"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
