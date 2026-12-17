"""ctas-with-no-data-registers-an-empty-hive-table-at-its-location."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ctas-with-no-data-registers-an-empty-hive-table-at-its-location"
GROUP = "data-plane"
SERVICES = ["athena", "glue", "s3"]


def _undo(fn, *gone: str):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _query(ctx, athena, wg: str, sql: str) -> tuple[str, dict]:
    """Start ``sql`` in ``wg`` and return its id and terminal status."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", qid), (
        f"QueryExecutionId {qid!r} is not a UUID"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(240.0, (left or 240.0) - 40.0))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qid, status
        if time.monotonic() > deadline:
            raise AssertionError(f"{sql!r} stayed {status['State']!r} past its wait")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CTAS ... WITH NO DATA into an empty external_location registers a Hive external table of
    string columns there in the Glue Data Catalog, with the Hive Parquet serde and formats CTAS
    defaults to, writes no object under it and counts zero rows.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/create-table-as.html
    """
    athena = ctx.client("athena")
    glue = ctx.client("glue")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ctasnd-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_undo(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    db = ctx.unique_name("sim2real_ctasnd_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    wg = ctx.unique_name("sim2real-ctasnd-")
    athena.create_work_group(
        Name=wg,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": False,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(
        lambda: athena.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True),
        "InvalidRequestException",
    ))

    location = f"s3://{bucket}/empty-table/"
    ctx.on_cleanup(_undo(
        lambda: glue.delete_table(DatabaseName=db, Name="t"), "EntityNotFoundException"
    ))
    _, created = _query(ctx, athena, wg, (
        f"CREATE TABLE {db}.t WITH (table_type = 'HIVE', is_external = true, "
        f"external_location = '{location}') AS SELECT cast(NULL AS varchar) AS a, "
        "cast(NULL AS varchar) AS b, cast(NULL AS varchar) AS c WITH NO DATA"
    ))
    assert created["State"] == "SUCCEEDED", (
        f"CTAS WITH NO DATA ended {created['State']!r}: {created.get('StateChangeReason')!r}"
    )

    table = glue.get_table(DatabaseName=db, Name="t")["Table"]
    assert table["TableType"] == "EXTERNAL_TABLE", f"Glue table type is {table['TableType']!r}"
    sd = table["StorageDescriptor"]
    columns = [(c["Name"], c["Type"]) for c in sd["Columns"]]
    assert columns == [("a", "string"), ("b", "string"), ("c", "string")], (
        f"Glue columns are {columns!r}, expected a, b, c of type string"
    )
    assert sd["Location"].rstrip("/") == location.rstrip("/"), (
        f"Glue location is {sd['Location']!r}, expected the external_location {location!r}"
    )
    assert table["PartitionKeys"] == [], f"partition keys {table['PartitionKeys']!r}"
    storage = (sd["SerdeInfo"]["SerializationLibrary"], sd["InputFormat"], sd["OutputFormat"])
    assert storage == (
        "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe",
        "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
        "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
    ), f"Glue serde, input and output formats are {storage!r}, expected the Hive Parquet ones"

    listed = s3.list_objects_v2(Bucket=bucket, Prefix="empty-table/")
    keys = [o["Key"] for o in listed.get("Contents", [])]
    assert keys == [], f"WITH NO DATA wrote objects under the table location: {keys!r}"

    count_id, counted = _query(ctx, athena, wg, f"SELECT count(*) AS n FROM {db}.t")
    assert counted["State"] == "SUCCEEDED", (
        f"count(*) ended {counted['State']!r}: {counted.get('StateChangeReason')!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=count_id)["ResultSet"]["Rows"]
    values = [[d.get("VarCharValue") for d in r["Data"]] for r in rows]
    assert values == [["n"], ["0"]], f"count(*) on the new table returned {values!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
