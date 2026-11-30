"""athena-list-table-metadata-expression-narrows-to-views."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "athena-list-table-metadata-expression-narrows-to-views"
GROUP = "table-not-view"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListTableMetadata with Expression `v_*` returns only the view (TableType VIRTUAL_VIEW); with
    no expression it returns both entries, the table without a TableType key. Glue GetTables with
    the regex `v_.*` narrows the same way.
    """
    est = _t0_estate(ctx)
    db, table, wg = est["db"], est["table"], est["wg"]
    ex, _ = _athena(ctx, wg, f'CREATE VIEW "{db}"."v_recent" AS SELECT id FROM "{db}"."{table}"')
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE VIEW ended {ex['Status']!r}"
    ath = ctx.client("athena")

    def _list(**kw) -> list:
        out = []
        for page in ath.get_paginator("list_table_metadata").paginate(
                CatalogName="AwsDataCatalog", DatabaseName=db, **kw):
            out.extend((t["Name"], t.get("TableType")) for t in page["TableMetadataList"])
        return sorted(out, key=lambda x: x[0])

    everything = _list()
    assert everything == sorted([(table, None), ("v_recent", "VIRTUAL_VIEW")], key=lambda x: x[0]), (
        f"the unfiltered listing is {everything!r}"
    )
    narrowed = _list(Expression="v_*")
    assert narrowed == [("v_recent", "VIRTUAL_VIEW")], f"Expression 'v_*' returned {narrowed!r}"
    glue_narrowed = [(t["Name"], t.get("TableType")) for t in
                     ctx.client("glue").get_tables(DatabaseName=db, Expression="v_.*")["TableList"]]
    assert glue_narrowed == [("v_recent", "VIRTUAL_VIEW")], f"Glue Expression 'v_.*' returned {glue_narrowed!r}"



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
