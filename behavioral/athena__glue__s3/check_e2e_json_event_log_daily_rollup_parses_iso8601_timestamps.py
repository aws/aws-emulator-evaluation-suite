"""e2e-json-event-log-daily-rollup-parses-iso8601-timestamps."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-json-event-log-daily-rollup-parses-iso8601-timestamps"
GROUP = "e2e-log-analytics"
SERVICES = ['athena', 'glue', 's3']


@tags('axis:happy-path', 'cap:c3', 'concern:data-plane', 'concern:e2e', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """JSON event lines in S3 behind a Glue table roll up per day: from_iso8601_timestamp,
    date_format, date_parse and from_unixtime parse and format the event times, and the per-day
    counts match the seeded events.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    wg = _workgroup(ctx, bucket)
    db = _database(ctx, _sql_name(ctx, "sim2real_behav_db_"))
    events = [("2024-03-01T08:15:00Z", "click"), ("2024-03-01T23:59:59Z", "view"),
              ("2024-03-02T00:00:01Z", "click")]
    body = "".join(json.dumps({"ts": ts, "kind": kind}) + "\n" for ts, kind in events).encode()
    s3.put_object(Bucket=bucket, Key="events/2024/03/events.json", Body=body)
    table = _sql_name(ctx, "sim2real_behav_events_")
    ctx.client("glue").create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE", "Parameters": {"EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "ts", "Type": "string"}, {"Name": "kind", "Type": "string"}],
            "Location": f"s3://{bucket}/events/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.openx.data.jsonserde.JsonSerDe"}}})
    ctx.on_cleanup(lambda: _drop_table(ctx, db, table))

    _, rows = _select(ctx, wg, f"SELECT date_format(from_iso8601_timestamp(ts), '%Y-%m-%d') AS day, "
                               f"count(*) AS n FROM {db}.{table} GROUP BY 1 ORDER BY 1")
    assert rows == [["2024-03-01", "2"], ["2024-03-02", "1"]], f"the daily rollup is {rows!r}"

    _, rows = _select(ctx, wg, "SELECT date_format(date_parse('2024-03-02', '%Y-%m-%d'), '%Y/%m/%d') AS p, "
                               "date_format(from_unixtime(86400), '%Y-%m-%d') AS u")
    assert rows == [["2024/03/02", "1970-01-02"]], f"date_parse / from_unixtime gave {rows!r}"


def _sql_name(ctx, prefix: str) -> str:
    """A Glue/Athena identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx, prefix: str = "sim2real-behav-athena-") -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {}
    # us-east-1 alone rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every version and delete marker, then the bucket. A failure raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _workgroup(ctx, bucket: str) -> str:
    """A private workgroup whose results land in the check's own bucket."""
    athena = ctx.client("athena")
    name = ctx.unique_name("sim2real-behav-wg-")
    athena.create_work_group(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"}})
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    return name


def _database(ctx, name: str) -> str:
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_database(ctx, name))
    return name


def _drop_database(ctx, name: str) -> None:
    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _drop_table(ctx, database: str, name: str) -> None:
    try:
        ctx.client("glue").delete_table(DatabaseName=database, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _query(ctx, workgroup: str, sql: str, **kwargs) -> tuple[str, dict]:
    """Start a query and poll it to a TERMINAL state. Returns (id, the QueryExecution)."""
    athena = ctx.client("athena")
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, **kwargs)[
        "QueryExecutionId"]
    execution = _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=120, interval_s=1.0, description=f"query {qid} terminal")
    return qid, execution


def _result(ctx, qid: str) -> tuple[list[dict], list[list]]:
    """(ColumnInfo, every row including the header row) of a finished query, paginated."""
    rows: list[list] = []
    columns: list[dict] = []
    for page in ctx.client("athena").get_paginator("get_query_results").paginate(
            QueryExecutionId=qid):
        columns = columns or page["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
        rows += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return columns, rows


def _select(ctx, workgroup: str, sql: str, **kwargs) -> tuple[list[dict], list[list]]:
    """A statement that must SUCCEED: (ColumnInfo, the rows after the header row)."""
    qid, execution = _query(ctx, workgroup, sql, **kwargs)
    status = execution["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}")
    columns, rows = _result(ctx, qid)
    return columns, rows[1:]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
