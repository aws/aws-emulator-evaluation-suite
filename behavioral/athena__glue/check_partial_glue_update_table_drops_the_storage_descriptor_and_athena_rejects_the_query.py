"""partial-glue-update-table-drops-the-storage-descriptor-and-athena-rejects-the-query."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partial-glue-update-table-drops-the-storage-descriptor-and-athena-rejects-the-query"
GROUP = "catalog-overwrite"
SERVICES = ["athena", "glue"]

_ROWS = "7,north\n9,south\n"
_PROP = "read_restored_glacier_objects"


def _ident(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_workgroup(athena, workgroup: str) -> None:
    """Delete ``workgroup``; only Athena's not-found answer to a read counts as already gone."""
    try:
        athena.get_work_group(WorkGroup=workgroup)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "InvalidRequestException" and "not found" in err["Message"].lower():
            return
        raise
    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)


def _full_input(table: str, location: str, params: dict) -> dict:
    return {
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": params,
        "StorageDescriptor": {
            "Columns": [{"Name": "region_id", "Type": "int"}, {"Name": "zone", "Type": "string"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    }


def _query(ctx, athena, workgroup: str, db: str, sql: str) -> dict:
    """Run ``sql`` to a terminal state and return its QueryExecution."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": db},
    )["QueryExecutionId"]
    left = ctx.time_left()
    deadline = time.monotonic() + min(180.0, left - 20 if left else 180.0)
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return qe
        if time.monotonic() > deadline:
            raise AssertionError(f"query {sql!r} still {qe['Status']['State']!r} at its deadline")
        time.sleep(1)


def _rows(athena, qe: dict) -> list[list[str]]:
    assert qe["Status"]["State"] == "SUCCEEDED", (
        f"query {qe['Query']!r} ended {qe['Status']['State']!r}: {qe['Status'].get('AthenaError')!r}"
    )
    out = []
    pages = athena.get_paginator("get_query_results").paginate(
        QueryExecutionId=qe["QueryExecutionId"])
    for page in pages:
        out.extend([d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"])
    return out


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateTable replaces the whole table: a TableInput of only Parameters drops the columns and
    storage descriptor, so Athena refuses to read it, and a full TableInput with the same
    property makes the rows readable again."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-ovw-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="data/part-0.csv", Body=_ROWS.encode())
    location = f"s3://{bucket}/data/"

    workgroup = ctx.unique_name("sim2real-xsvc-ovw-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _delete_workgroup(athena, w))

    db = _ident(ctx, "sim2real_xsvc_ovw_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_database(Name=d), "EntityNotFoundException"))
    table = "zones"
    glue.create_table(DatabaseName=db, TableInput=_full_input(table, location, {"classification": "csv"}))
    ctx.on_cleanup(_teardown(lambda d=db: glue.delete_table(DatabaseName=d, Name=table),
                             "EntityNotFoundException"))

    before = _rows(athena, _query(ctx, athena, workgroup, db,
                                  f"SELECT region_id, zone FROM {table} ORDER BY region_id"))
    assert before[1:] == [["7", "north"], ["9", "south"]], (
        f"Athena read {before!r} before the update, expected the two CSV rows"
    )

    glue.update_table(DatabaseName=db, TableInput={"Name": table, "Parameters": {_PROP: "true"}})

    stored = glue.get_table(DatabaseName=db, Name=table)["Table"]
    assert stored.get("Parameters") == {_PROP: "true"}, (
        f"Glue holds Parameters {stored.get('Parameters')!r}; the overwrite should leave only {_PROP}"
    )
    sd = stored.get("StorageDescriptor", {})
    assert sd.get("Columns", []) == [] and "Location" not in sd, (
        f"Glue kept storage descriptor {sd!r} after an UpdateTable that omitted it"
    )
    meta = athena.get_table_metadata(CatalogName="AwsDataCatalog", DatabaseName=db,
                                     TableName=table)["TableMetadata"]
    assert meta.get("Columns", []) == [], (
        f"Athena still reports columns {meta.get('Columns')!r} for the overwritten table"
    )

    refused = _query(ctx, athena, workgroup, db, f"SELECT region_id FROM {table}")
    assert refused["Status"]["State"] == "FAILED", (
        f"the query on the overwritten table ended {refused['Status']['State']!r}, expected FAILED"
    )
    err = refused["Status"].get("AthenaError", {})
    assert (err.get("ErrorCategory"), err.get("ErrorType")) == (2, 1200), (
        f"the query on the overwritten table failed with {err!r}, expected user error "
        "category 2, type 1200"
    )

    glue.update_table(DatabaseName=db,
                      TableInput=_full_input(table, location, {"classification": "csv", _PROP: "true"}))
    after = _rows(athena, _query(ctx, athena, workgroup, db,
                                 f"SELECT region_id, zone FROM {table} ORDER BY region_id"))
    assert after[1:] == [["7", "north"], ["9", "south"]], (
        f"Athena read {after!r} after the full TableInput, expected the two CSV rows again"
    )
    props = _rows(athena, _query(ctx, athena, workgroup, db,
                                 f"SHOW TBLPROPERTIES {table}('{_PROP}')"))
    assert props == [[f"{_PROP}\ttrue"]], (
        f"SHOW TBLPROPERTIES returned {props!r}, expected one tab-separated {_PROP} true row"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
