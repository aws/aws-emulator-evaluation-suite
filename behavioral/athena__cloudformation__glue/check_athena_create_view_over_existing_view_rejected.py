"""athena-create-view-over-existing-view-rejected."""

from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-create-view-over-existing-view-rejected"
GROUP = "table-not-view"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second plain CREATE VIEW on an existing view name fails (ErrorCategory 1, ErrorType 1502)
    and leaves the stored definition unchanged; CREATE OR REPLACE VIEW then succeeds and replaces
    it. Both outcomes are observed only in the catalog's encoded SQL, not in the statement envelope.
    """
    est = _t0_estate(ctx)
    db, table, wg = est["db"], est["table"], est["wg"]
    glue = ctx.client("glue")

    def _sql() -> str:
        text = glue.get_table(DatabaseName=db, Name="v_recent")["Table"]["ViewOriginalText"]
        return json.loads(base64.b64decode(text[len("/* Presto View: "):-len(" */")]))["originalSql"]

    ex, _ = _athena(ctx, wg, f'CREATE VIEW "{db}"."v_recent" AS SELECT id FROM "{db}"."{table}" WHERE id > 1')
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE VIEW ended {ex['Status']!r}"
    before = _sql()
    assert "id > 1" in before, f"the stored definition is {before!r}"

    ex, _ = _athena(ctx, wg, f'CREATE VIEW "{db}"."v_recent" AS SELECT id FROM "{db}"."{table}" WHERE id > 7')
    assert _failure(ex) == ("FAILED", 1, 1502), (
        f"re-creating an existing view ended {_failure(ex)!r}, expected ('FAILED', 1, 1502)"
    )
    assert _sql() == before, f"the refused CREATE VIEW changed the definition to {_sql()!r}"

    ex, _ = _athena(ctx, wg, f'CREATE OR REPLACE VIEW "{db}"."v_recent" AS SELECT id FROM "{db}"."{table}" '
                             "WHERE id > 7")
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE OR REPLACE VIEW ended {ex['Status']!r}"
    after = _sql()
    assert "id > 7" in after and "id > 1" not in after, f"after the replace the definition is {after!r}"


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
    """Delete every object VERSION and delete marker; return what remains.

    The data bucket is versioned, so a plain delete_objects leaves versions behind and the bucket
    delete fails BucketNotEmpty. NoSuchBucket means nothing is left.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    left = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return left


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, deleted (every version) on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athorigin-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        # S3 CreateBucket rejects an explicit LocationConstraint naming us-east-1 itself.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        _empty_bucket(ctx, bucket)
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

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
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return db


#: NO TableType and a bare LazySimpleSerDe (no field.delim): both omissions are load-bearing for
#: what Athena reports about the table.
_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


def _make_table(ctx, db: str, bucket: str, *, table_type: str | None = None) -> str:
    """A Glue table of this check's fixed column and storage shape, created through the Glue API."""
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
        try:
            ath.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise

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
