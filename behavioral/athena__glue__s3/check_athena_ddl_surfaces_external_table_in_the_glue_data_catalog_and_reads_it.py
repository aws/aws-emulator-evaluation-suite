"""athena-ddl-surfaces-external-table-in-the-glue-data-catalog-and-reads-it."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "athena-ddl-surfaces-external-table-in-the-glue-data-catalog-and-reads-it"
GROUP = "catalog-propagation"
SERVICES = ["athena", "glue", "s3"]

_CSV = "deal_id,merchant_id,amount\nD001,M01,199\nD002,M02,349\nD003,M01,89\n"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Athena DDL writes through to the Glue catalog (database, external table, normalised LOCATION,
    parameters), and a SELECT COUNT(*) over the table reads the seeded S3 rows.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/create-table.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    glue = ctx.client("glue")

    bucket = ctx.unique_name("sim2real-scn-athena-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_object(Bucket=bucket, Key="deals/part-00000.csv", Body=_CSV.encode())

    results = f"s3://{bucket}/athena-results/"
    # A Glue database name may not contain '-', so normalise the unique suffix.
    database = ctx.unique_name("sim2real_scn_deals_").replace("-", "_")

    _run_query(athena, f"CREATE DATABASE `{database}`", results)
    ctx.on_cleanup(lambda: _delete_database(ctx, database))

    # --- the DDL is visible in GLUE, not just to Athena.
    db = glue.get_database(Name=database)["Database"]
    assert db["Name"] == database, (
        f"Glue returned a database named {db['Name']!r} for the name Athena created "
        f"({database!r})"
    )
    sts_account = ctx.client("sts").get_caller_identity()["Account"]
    assert db.get("CatalogId") == sts_account, (
        f"the database must live in this account's catalog {sts_account!r}, Glue reports "
        f"CatalogId={db.get('CatalogId')!r}"
    )

    table = "deals"
    _run_query(
        athena,
        f"CREATE EXTERNAL TABLE `{database}`.`{table}` "
        "(deal_id string, merchant_id string, amount int) "
        "ROW FORMAT SERDE 'org.apache.hadoop.hive.serde2.OpenCSVSerde' "
        f"LOCATION 's3://{bucket}/deals/' "
        "TBLPROPERTIES ('skip.header.line.count'='1')",
        results,
    )

    # Paginate: a single page is not necessarily the whole table list.
    names = _table_names(glue, database)
    assert names == [table], (
        f"the database should hold exactly the one table the DDL created, Glue lists {names!r}"
    )

    meta = glue.get_table(DatabaseName=database, Name=table)["Table"]
    assert meta.get("TableType") == "EXTERNAL_TABLE", (
        f"a CREATE EXTERNAL TABLE must register as EXTERNAL_TABLE, Glue reports "
        f"{meta.get('TableType')!r}"
    )
    sd = meta.get("StorageDescriptor") or {}
    # Glue stores LOCATION 's3://<bucket>/deals/' with the trailing slash stripped.
    assert sd.get("Location") == f"s3://{bucket}/deals", (
        f"the LOCATION clause reached Glue as {sd.get('Location')!r}; real AWS normalises "
        f"'s3://{bucket}/deals/' to 's3://{bucket}/deals' (trailing slash stripped)"
    )
    columns = [(c["Name"], c["Type"]) for c in sd.get("Columns") or []]
    assert columns == [("deal_id", "string"), ("merchant_id", "string"), ("amount", "int")], (
        f"the column list must stay an ordered list of name/type maps, Glue reports {columns!r}"
    )
    params = meta.get("Parameters") or {}
    assert params.get("skip.header.line.count") == "1", (
        f"TBLPROPERTIES did not round-trip into Glue Parameters: {params!r}"
    )
    # CREATE EXTERNAL TABLE also makes Glue add EXTERNAL=TRUE, which the DDL never wrote.
    assert params.get("EXTERNAL") == "TRUE", (
        f"an EXTERNAL table must carry the synthesised EXTERNAL=TRUE parameter, Glue reports "
        f"{params!r}"
    )

    # --- the table is not merely registered: it reads the seeded objects.
    rows = _run_query(athena, f'SELECT COUNT(*) FROM "{database}"."{table}"', results)
    count = _first_scalar(athena, rows)
    assert count == "3", (
        f"SELECT COUNT(*) over the seeded prefix returned {count!r}; the object holds 3 data rows "
        f"under a skipped header, so the table is registered but not actually reading S3"
    )


def _run_query(athena, sql: str, output: str) -> str:
    """Start a query, poll to a TERMINAL state, and assert SUCCEEDED. Returns the execution id."""
    qid = athena.start_query_execution(
        QueryString=sql, ResultConfiguration={"OutputLocation": output}
    )["QueryExecutionId"]
    execution = _poll_until(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=180.0,
        interval_s=2.0,
        description=f"query {qid} reaches a terminal state",
    )
    state = execution["Status"]["State"]
    assert state == "SUCCEEDED", (
        f"query {sql!r} ended {state!r}: "
        f"{execution['Status'].get('StateChangeReason', '<no reason>')}"
    )
    return qid


def _first_scalar(athena, qid: str) -> str:
    """The single value in the first data row of a query result, header row skipped."""
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    assert len(rows) >= 1, f"query {qid} returned no rows at all: {rows!r}"
    data = rows[-1]["Data"]
    assert len(data) == 1, f"expected a single-column result, got {data!r}"
    return data[0].get("VarCharValue")


def _table_names(glue, database: str) -> list[str]:
    """Every table in the database, paginated."""
    names: list[str] = []
    for page in glue.get_paginator("get_tables").paginate(DatabaseName=database):
        names.extend(t["Name"] for t in page.get("TableList") or [])
    return sorted(names)


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy and return it; raise on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_database(ctx, database: str) -> None:
    """Glue cascades table deletion with the database, so one call undoes both creates."""
    try:
        ctx.client("glue").delete_database(Name=database)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("EntityNotFoundException",):
            raise RuntimeError(f"could not delete glue database {database}: {exc}") from exc


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; only NoSuchBucket is clean."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
