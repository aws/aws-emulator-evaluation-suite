"""athena-create-table-if-not-exists-keeps-the-api-table-and-plain-create-fails."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-create-table-if-not-exists-keeps-the-api-table-and-plain-create-fails"
GROUP = "table-lookup"
SERVICES = ["athena", "cloudformation", "glue"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Athena CREATE EXTERNAL TABLE IF NOT EXISTS over a table the Glue API created succeeds and
    changes nothing, the same DDL without IF NOT EXISTS fails, and it creates a fresh name: DDL
    rerun against an existing catalog entry must never overwrite its schema.
    """
    bucket = _make_bucket(ctx)
    db = _make_database(ctx)
    table = _make_table(ctx, db, bucket)
    wg = _make_workgroup(ctx, bucket)
    glue = ctx.client("glue")

    def _ddl(prefix: str, name: str) -> str:
        return (f"{prefix} `{db}`.`{name}` (other string) "
                f"LOCATION 's3://{bucket}/elsewhere/'")

    def _entry() -> tuple:
        t = glue.get_table(DatabaseName=db, Name=table)["Table"]
        return (t.get("VersionId"), [c["Name"] for c in t["StorageDescriptor"]["Columns"]],
                t.get("TableType"), t["StorageDescriptor"]["Location"])

    original = ("0", [c["Name"] for c in _COLUMNS], None, f"s3://{bucket}/data/")
    assert _entry() == original, f"the API-created table reads {_entry()!r}"

    ex = _athena(ctx, wg, _ddl("CREATE EXTERNAL TABLE IF NOT EXISTS", table))
    assert ex["Status"]["State"] == "SUCCEEDED", f"IF NOT EXISTS over the table ended {ex['Status']!r}"
    assert _entry() == original, f"IF NOT EXISTS changed the table to {_entry()!r}"

    ex = _athena(ctx, wg, _ddl("CREATE EXTERNAL TABLE", table))
    assert _failure(ex) == ("FAILED", 2, 1006), (
        f"a plain CREATE over the existing table ended {_failure(ex)!r}, expected ('FAILED', 2, 1006)"
    )
    assert _entry() == original, f"the refused CREATE changed the table to {_entry()!r}"

    fresh = _sql_name(ctx, "sim2real_athifne_new_")
    ex = _athena(ctx, wg, _ddl("CREATE EXTERNAL TABLE", fresh))
    assert ex["Status"]["State"] == "SUCCEEDED", f"the control CREATE ended {ex['Status']!r}"
    t = glue.get_table(DatabaseName=db, Name=fresh)["Table"]
    got = ([c["Name"] for c in t["StorageDescriptor"]["Columns"]], t.get("TableType"))
    assert got == (["other"], "EXTERNAL_TABLE"), f"the DDL-created table reads {got!r}"


_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _sql_name(ctx, prefix: str) -> str:
    """A unique name Athena DDL accepts: lowercase with underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, emptied and deleted on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athifne-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    return bucket


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table inside it."""
    glue = ctx.client("glue")
    db = _sql_name(ctx, "sim2real_athifne_db_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    return db


def _make_table(ctx, db: str, bucket: str) -> str:
    """A table created through the Glue API with no TableType, as a CloudFormation handler does."""
    name = _sql_name(ctx, "sim2real_athifne_tbl_")
    ctx.client("glue").create_table(DatabaseName=db, TableInput={
        "Name": name,
        "StorageDescriptor": {
            "Columns": [dict(c) for c in _COLUMNS],
            "Location": f"s3://{bucket}/data/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    return name  # the database's cascade delete owns its cleanup


def _make_workgroup(ctx, bucket: str) -> str:
    """A workgroup whose enforced result location is under the check's bucket."""
    ath = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athifne-wg-")
    ath.create_work_group(Name=wg, Configuration={
        "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
        "EnforceWorkGroupConfiguration": True})
    ctx.on_cleanup(_teardown(lambda: ath.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True),
                             "InvalidRequestException"))
    return wg


def _athena(ctx, wg: str, sql: str, *, timeout_s: float = 180.0) -> dict:
    """Run one statement to a terminal state and return its execution."""
    ath = ctx.client("athena")
    qid = ath.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    return _poll(lambda: ath.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
                 lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
                 timeout_s=timeout_s, interval_s=1.0, description=f"query {qid} reached a terminal state")


def _failure(ex) -> tuple:
    """(state, ErrorCategory, ErrorType): the structured refusal, never the free-text reason."""
    err = ex["Status"].get("AthenaError") or {}
    return ex["Status"]["State"], err.get("ErrorCategory"), err.get("ErrorType")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
