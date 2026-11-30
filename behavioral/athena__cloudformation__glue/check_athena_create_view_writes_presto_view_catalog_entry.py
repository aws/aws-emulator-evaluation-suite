"""athena-create-view-writes-presto-view-catalog-entry."""

from __future__ import annotations

import base64
import json
import time

from behavioral_harness import tags

CHECK = "athena-create-view-writes-presto-view-catalog-entry"
GROUP = "table-not-view"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Athena CREATE VIEW writes a Glue entry of TableType VIRTUAL_VIEW with ViewExpandedText
    `/* Presto View */`, a ViewOriginalText wrapping a base64 JSON document of the original SQL
    and columns in ENGINE types, presto_view=true, an empty Location, and Hive column types."""
    est = _t0_estate(ctx)
    db, table, wg = est["db"], est["table"], est["wg"]
    ex, _ = _athena(ctx, wg, f'CREATE VIEW "{db}"."v_recent" AS SELECT id, name FROM "{db}"."{table}" '
                             "WHERE id > 1")
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE VIEW ended {ex['Status']!r}"
    assert (ex.get("StatementType"), ex.get("SubstatementType")) == ("DDL", "CREATE_VIEW"), (
        f"the statement was classified {(ex.get('StatementType'), ex.get('SubstatementType'))!r}"
    )

    v = ctx.client("glue").get_table(DatabaseName=db, Name="v_recent")["Table"]
    assert v.get("TableType") == "VIRTUAL_VIEW", f"TableType is {v.get('TableType')!r}"
    assert v.get("ViewExpandedText") == "/* Presto View */", f"ViewExpandedText is {v.get('ViewExpandedText')!r}"
    assert (v.get("Parameters") or {}).get("presto_view") == "true", f"Parameters are {v.get('Parameters')!r}"
    assert v["StorageDescriptor"].get("Location") == "", (
        f"a view's storage location is {v['StorageDescriptor'].get('Location')!r}, expected ''"
    )
    hive_cols = [(c["Name"], c["Type"]) for c in v["StorageDescriptor"]["Columns"]]
    assert hive_cols == [("id", "bigint"), ("name", "string")], f"the view's Hive columns are {hive_cols!r}"

    text = v.get("ViewOriginalText") or ""
    prefix, suffix = "/* Presto View: ", " */"
    assert text.startswith(prefix) and text.endswith(suffix), f"ViewOriginalText is {text[:60]!r}..."
    doc = json.loads(base64.b64decode(text[len(prefix):-len(suffix)]))
    assert "WHERE (id > 1)" in doc.get("originalSql", ""), f"the encoded SQL is {doc.get('originalSql')!r}"
    engine_cols = [(c["name"], c["type"]) for c in doc.get("columns", [])]
    assert engine_cols == [("id", "bigint"), ("name", "varchar")], (
        f"the encoded engine columns are {engine_cols!r}"
    )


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only the resource's own
    ``not_found`` codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, so the bucket delete that follows does not
    fail BucketNotEmpty (the data bucket is versioned)."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, deleted (every version) on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athorigin-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is CreateBucket's implicit default region; passing a LocationConstraint for it is rejected.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        _empty_bucket(ctx, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    return bucket


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table and view inside it."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-athorigin-db-")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    return db


#: The table, column for column: a CDK `CfnTable` with NO tableType and a bare
#: LazySimpleSerDe (no field.delim). Both omissions are load-bearing for what Athena reports.
_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


def _make_table(ctx, db: str, bucket: str, *, table_type: str | None = None) -> str:
    """The table shape, created through the Glue API exactly as the CFN handler does."""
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

    ctx.on_cleanup(lambda: ath.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True))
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
    """bucket -> database -> the table -> a workgroup, each cleanup registered
    immediately after its create (LIFO tears them down in reverse)."""
    bucket = _make_bucket(ctx)
    db = _make_database(ctx)
    table = _make_table(ctx, db, bucket)
    wg = _make_workgroup(ctx, bucket)
    return {"bucket": bucket, "db": db, "table": table, "wg": wg}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
