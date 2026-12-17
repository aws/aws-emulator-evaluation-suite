"""athena-drop-table-takes-the-glue-partition-index-and-a-recreated-table-has-none."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-drop-table-takes-the-glue-partition-index-and-a-recreated-table-has-none"
GROUP = "partition-indexes"
SERVICES = ["athena", "glue"]

_FINAL = ("SUCCEEDED", "FAILED", "CANCELLED")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _clear_workgroup(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException" and "is not found" in err["Message"]):
            raise


def _until(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 40.0)))


def _athena_sql(ctx, athena, workgroup: str, database: str, sql: str) -> None:
    """Run one statement and require it to succeed."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": database},
    )["QueryExecutionId"]
    stop = _until(ctx, 180.0)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in _FINAL:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{sql[:60]!r} was still {status['State']!r} at its limit")
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", (
        f"{sql[:60]!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )


def _indexes(glue, database: str, table: str) -> dict[str, str]:
    """Index name -> IndexStatus for every index GetPartitionIndexes lists."""
    out: dict[str, str] = {}
    token = None
    for _ in range(10):
        kwargs = {"DatabaseName": database, "TableName": table}
        if token:
            kwargs["NextToken"] = token
        page = glue.get_partition_indexes(**kwargs)
        out.update({d["IndexName"]: d["IndexStatus"] for d in page["PartitionIndexDescriptorList"]})
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError("GetPartitionIndexes kept returning a NextToken after 10 pages")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Glue to refuse the call, it answered {answer!r}")


def _ddl(table: str, location: str) -> str:
    return (f"CREATE EXTERNAL TABLE {table} (id int, note string) PARTITIONED BY (day string) "
            f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION '{location}'")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Athena DROP TABLE deletes the Glue table with its partition index: GetPartitionIndexes on it
    is refused EntityNotFoundException, and a table Athena recreates under the same name lists no
    index until one is created for it."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-pdrop-").lower()
    params = {"Bucket": bucket}
    # A bucket in us-east-1 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-pdrop-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/answers/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _clear_workgroup(athena, w))

    database = ctx.unique_name("sim2real_xsvc_pdrop_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    table = "journal"
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=table),
                             "EntityNotFoundException"))
    location = f"s3://{bucket}/journal/"

    _athena_sql(ctx, athena, workgroup, database, _ddl(table, location))
    _athena_sql(ctx, athena, workgroup, database,
                f"ALTER TABLE {table} ADD PARTITION (day='d1') LOCATION '{location}day=d1/'")
    glue.create_partition_index(DatabaseName=database, TableName=table,
                                PartitionIndex={"IndexName": "by_day", "Keys": ["day"]})
    stop = _until(ctx, 240.0)
    while True:
        seen = _indexes(glue, database, table)
        if seen.get("by_day") in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the index never settled before the drop; listed {seen!r}")
        time.sleep(2)
    assert seen == {"by_day": "ACTIVE"}, f"before the drop the table listed indexes {seen!r}"

    _athena_sql(ctx, athena, workgroup, database, f"DROP TABLE {table}")
    got = _refusal(lambda: glue.get_partition_indexes(DatabaseName=database, TableName=table))
    assert got == ("EntityNotFoundException", f"Table {table} not found."), (
        f"GetPartitionIndexes on the dropped table answered {got!r}"
    )

    _athena_sql(ctx, athena, workgroup, database, _ddl(table, location))
    recreated = glue.get_table(DatabaseName=database, Name=table)["Table"]
    keys = [k["Name"] for k in recreated["PartitionKeys"]]
    assert keys == ["day"], f"the recreated table has partition keys {keys!r}"
    assert _indexes(glue, database, table) == {}, "the recreated table inherited a partition index"
    parts = glue.get_partitions(DatabaseName=database, TableName=table)["Partitions"]
    assert parts == [], f"the recreated table inherited partitions {[p['Values'] for p in parts]!r}"

    glue.create_partition_index(DatabaseName=database, TableName=table,
                                PartitionIndex={"IndexName": "by_day", "Keys": ["day"]})
    stop = _until(ctx, 240.0)
    while True:
        again = _indexes(glue, database, table)
        if again.get("by_day") in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the reused index name never settled; listed {again!r}")
        time.sleep(2)
    assert again == {"by_day": "ACTIVE"}, f"the index name reused on the new table read {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
