"""iceberg-schema-update-on-a-hive-table-rejected-and-writes-no-metadata."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iceberg-schema-update-on-a-hive-table-rejected-and-writes-no-metadata"
GROUP = "iceberg-schema-evolution"
SERVICES = ["glue", "s3"]

_TAG = {"sim2real": "iceberg-update-on-hive-table"}
_COLUMNS = [{"Name": "device", "Type": "string"}, {"Name": "reading", "Type": "double"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object under the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    return sorted(o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in p.get("Contents", []))


def _add_column(glue, db: str, table: str, location: str):
    """An Iceberg add-schema update that appends a unit column."""
    return glue.update_table(
        DatabaseName=db,
        Name=table,
        UpdateOpenTableFormatInput={"UpdateIcebergInput": {"UpdateIcebergTableInput": {
            "Updates": [{
                "Location": location,
                "Schema": {"SchemaId": 1, "Type": "struct", "Fields": [
                    {"Id": 1, "Name": "device", "Type": "string", "Required": False},
                    {"Id": 2, "Name": "reading", "Type": "double", "Required": False},
                    {"Id": 3, "Name": "unit", "Type": "string", "Required": False},
                ]},
            }]
        }}},
    )


def _metadata_location_after(glue, db: str, table: str, old: str, budget_s: float = 60.0) -> str:
    """GetTable until metadata_location moves off ``old``; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        loc = glue.get_table(DatabaseName=db, Name=table)["Table"]["Parameters"].get(
            "metadata_location")
        if loc and loc != old:
            return loc
        if time.monotonic() > deadline:
            raise AssertionError(f"metadata_location stayed {loc!r} for {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Iceberg schema update through UpdateTable is refused on a plain Hive table, which keeps its
    columns and gains no metadata file in S3, while the same update on an Iceberg table at a sibling
    location writes a successor metadata file there.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ice-hive-")
    db = ctx.unique_name("sim2real_xsvc_icehive_").replace("-", "_")

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )

    glue.create_database(DatabaseInput={"Name": db}, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    ice_loc = f"s3://{bucket}/lake/iceberg_readings"
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="iceberg_readings"),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": "iceberg_readings", "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Location": ice_loc, "Columns": list(_COLUMNS)}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )
    first = glue.get_table(DatabaseName=db, Name="iceberg_readings")["Table"]["Parameters"][
        "metadata_location"]
    _add_column(glue, db, "iceberg_readings", ice_loc)
    second = _metadata_location_after(glue, db, "iceberg_readings", first)
    parsed = urlparse(second)
    meta = json.loads(s3.get_object(Bucket=bucket, Key=parsed.path.lstrip("/"))["Body"].read())
    fields = [f["name"] for s in meta["schemas"] if s["schema-id"] == meta["current-schema-id"]
              for f in s["fields"]]
    assert fields == ["device", "reading", "unit"], f"control update wrote fields {fields!r}"

    hive_loc = f"s3://{bucket}/lake/hive_readings"
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="hive_readings"),
                             "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": "hive_readings", "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Location": hive_loc, "Columns": list(_COLUMNS)}},
    )

    got = _refusal(lambda: _add_column(glue, db, "hive_readings", hive_loc))
    assert got == (
        "InvalidInputException", "Input table is not an iceberg table: hive_readings (type=null)"
    ), f"an Iceberg update of the Hive table answered {got!r}"

    hive = glue.get_table(DatabaseName=db, Name="hive_readings")["Table"]
    cols = [c["Name"] for c in hive["StorageDescriptor"]["Columns"]]
    assert cols == ["device", "reading"], f"the refused update changed the columns to {cols!r}"
    assert "metadata_location" not in hive.get("Parameters", {}), (
        f"the Hive table gained Iceberg parameters: {hive.get('Parameters')!r}"
    )
    written = _keys(s3, bucket, "lake/hive_readings")
    assert written == [], f"the refused update wrote objects under the Hive location: {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
