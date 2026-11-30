"""prepare-statement-sql-creates-a-workgroup-prepared-statement."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prepare-statement-sql-creates-a-workgroup-prepared-statement"
GROUP = "prepared-statements"
SERVICES = ['athena', 'glue', 's3']


@tags('axis:happy-path', 'cap:c1', 'concern:data-plane', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """PREPARE ... FROM creates a prepared statement in the workgroup that GetPreparedStatement
    returns, and DEALLOCATE PREPARE removes it again.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    wg = _workgroup(ctx, bucket)
    db = _database(ctx, _sql_name(ctx, "sim2real_behav_db_"))
    s3.put_object(Bucket=bucket, Key="data/orders/part-0.csv", Body=b"1,alpha,10.5\n2,beta,20.0\n3,gamma,7.25\n")
    table = _csv_table(ctx, db, _sql_name(ctx, "sim2real_behav_tbl_"), f"s3://{bucket}/data/orders/",
                       [("id", "int"), ("name", "string"), ("amount", "double")])

    athena = ctx.client("athena")
    stmt = _sql_name(ctx, "sim2real_behav_ps_")
    sql = f"SELECT name FROM {db}.{table} WHERE id = ?"
    ctx.on_cleanup(lambda: _delete_statement(ctx, wg, stmt))
    try:
        _, execution = _query(ctx, wg, f"PREPARE {stmt} FROM {sql}")
    except ClientError as exc:
        raise AssertionError(f"PREPARE {stmt} FROM ... was refused: {exc.response['Error']!r}") from exc
    assert execution["Status"]["State"] == "SUCCEEDED", f"PREPARE ended {execution['Status']!r}"
    got = athena.get_prepared_statement(StatementName=stmt, WorkGroup=wg)["PreparedStatement"]
    assert table in got["QueryStatement"] and "?" in got["QueryStatement"], (
        f"the prepared statement holds {got['QueryStatement']!r}")
    _, execution = _query(ctx, wg, f"DEALLOCATE PREPARE {stmt}")
    assert execution["Status"]["State"] == "SUCCEEDED", f"DEALLOCATE PREPARE ended {execution['Status']!r}"
    try:
        athena.get_prepared_statement(StatementName=stmt, WorkGroup=wg)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        expected = (
            "ResourceNotFoundException",
            f"No Prepared Statement with statement name {stmt} exists in WorkGroup {wg}",
        )
        assert got == expected, f"GetPreparedStatement after DEALLOCATE: expected {expected!r}, got {got!r}"
    else:
        raise AssertionError(f"{stmt} is still readable after DEALLOCATE PREPARE")


def _delete_statement(ctx, wg: str, stmt: str) -> None:
    try:
        ctx.client("athena").delete_prepared_statement(StatementName=stmt, WorkGroup=wg)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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


def _csv_table(ctx, database: str, name: str, location: str, columns, partition_keys=()) -> str:
    """A comma-delimited text table registered through the Glue API."""
    ctx.client("glue").create_table(DatabaseName=database, TableInput={
        "Name": name,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"EXTERNAL": "TRUE"},
        "PartitionKeys": [{"Name": n, "Type": t} for n, t in partition_keys],
        "StorageDescriptor": {
            "Columns": [{"Name": n, "Type": t} for n, t in columns],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(lambda: _drop_table(ctx, database, name))
    return name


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
