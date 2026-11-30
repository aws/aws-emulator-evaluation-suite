"""athena-ddl-table-carries-external-table-type-api-table-omits-it."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "athena-ddl-table-carries-external-table-type-api-table-omits-it"
GROUP = "table-origin-fingerprint"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Athena CREATE EXTERNAL TABLE writes TableType EXTERNAL_TABLE, EXTERNAL=TRUE, Owner hadoop,
    NumberOfBuckets -1 and the delimiter as serde parameters; the Glue-API path with the same
    columns writes no TableType, no Owner, empty Parameters and NumberOfBuckets 0.
    """
    est = _t0_estate(ctx)
    db, table, wg, bucket = est["db"], est["table"], est["wg"], est["bucket"]
    glue = ctx.client("glue")
    ex, _ = _athena(ctx, wg, f"CREATE EXTERNAL TABLE `{db}`.`ddl_tbl` (id bigint, name string, "
                             "`timestamp` timestamp) ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' "
                             f"LOCATION 's3://{bucket}/ddl/'")
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE EXTERNAL TABLE ended {ex['Status']!r}"

    ddl = glue.get_table(DatabaseName=db, Name="ddl_tbl")["Table"]
    api = glue.get_table(DatabaseName=db, Name=table)["Table"]

    def _print(t: dict) -> dict:
        sd = t["StorageDescriptor"]
        return {"TableType": t.get("TableType"), "Owner": t.get("Owner"),
                "EXTERNAL": (t.get("Parameters") or {}).get("EXTERNAL"),
                "NumberOfBuckets": sd.get("NumberOfBuckets"),
                "field.delim": (sd.get("SerdeInfo", {}).get("Parameters") or {}).get("field.delim")}

    assert _print(ddl) == {"TableType": "EXTERNAL_TABLE", "Owner": "hadoop", "EXTERNAL": "TRUE",
                           "NumberOfBuckets": -1, "field.delim": ","}, (
        f"the Athena-DDL table's fingerprint is {_print(ddl)!r}"
    )
    assert _print(api) == {"TableType": None, "Owner": None, "EXTERNAL": None,
                           "NumberOfBuckets": 0, "field.delim": None}, (
        f"the Glue-API table's fingerprint is {_print(api)!r}"
    )
    cols = [(c["Name"], c["Type"]) for c in ddl["StorageDescriptor"]["Columns"]]
    assert cols == [(c["Name"], c["Type"]) for c in _COLUMNS], f"the DDL table's columns are {cols!r}"



def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (a failure raises).
    The bucket is versioned, so a plain delete_objects leaves versions and DeleteBucket fails
    BucketNotEmpty. NoSuchBucket means nothing is left."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, deleted (every version) on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athorigin-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        _empty_bucket(ctx, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    return bucket


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table and view inside it."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-athorigin-db-")
    glue.create_database(DatabaseInput={"Name": db})

    def _drop() -> None:
        try:
            glue.delete_database(Name=db)
        except Exception as exc:  # noqa: BLE001
            if "EntityNotFound" not in str(exc):
                raise

    ctx.on_cleanup(_drop)
    return db


#: The stack's table, column for column: CDK `CfnTable` with NO tableType and a bare
#: LazySimpleSerDe (no field.delim). Both omissions are load-bearing for what Athena reports.
_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


def _make_table(ctx, db: str, bucket: str, *, table_type: str | None = None) -> str:
    """The stack's table shape, created through the Glue API exactly as the CFN handler does."""
    name = ctx.unique_name("sim2real-athorigin-tbl-")
    table_input = {
        "Name": name,
        "StorageDescriptor": {
            "Columns": [dict(c) for c in _COLUMNS],
            "Location": f"s3://{bucket}/data/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
            },
        },
    }
    if table_type is not None:
        table_input["TableType"] = table_type
    ctx.client("glue").create_table(DatabaseName=db, TableInput=table_input)
    return name  # the database's cascade delete owns its cleanup


def _make_workgroup(ctx, bucket: str) -> str:
    """An Athena workgroup whose ENFORCED result location is under the given bucket, so no query
    depends on the account's primary workgroup configuration."""
    ath = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athorigin-wg-")
    ath.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
            "EnforceWorkGroupConfiguration": True,
        },
    )

    def _drop() -> None:
        ath.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True)

    ctx.on_cleanup(_drop)
    return wg


def _athena(ctx, wg: str, sql: str, *, timeout_s: float = 180.0):
    """Run one statement to a TERMINAL state; return (execution, rows). Rows only on SUCCEEDED,
    paginated, each a list of VarCharValue (None for SQL NULL)."""
    ath = ctx.client("athena")
    qid = ath.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    ex = _poll(
        lambda: ath.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=timeout_s, interval_s=1.0, description=f"query {qid} reached a terminal state",
    )
    rows: list[list] = []
    if ex["Status"]["State"] == "SUCCEEDED":
        for page in ath.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
            rows.extend([d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"])
    return ex, rows


def _failure(ex) -> tuple:
    """(state, ErrorCategory, ErrorType) of a query execution: the structured refusal, never the
    free-text message, which Athena does not keep stable."""
    err = ex["Status"].get("AthenaError") or {}
    return ex["Status"]["State"], err.get("ErrorCategory"), err.get("ErrorType")


def _t0_estate(ctx) -> dict:
    """bucket -> database -> the stack-shaped table -> a workgroup, each cleanup registered
    immediately after its create (LIFO tears them down in reverse)."""
    bucket = _make_bucket(ctx)
    db = _make_database(ctx)
    table = _make_table(ctx, db, bucket)
    wg = _make_workgroup(ctx, bucket)
    return {"bucket": bucket, "db": db, "table": table, "wg": wg}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
