"""glue-partition-index-backfills-athena-added-partitions-and-serves-filtered-query."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-partition-index-backfills-athena-added-partitions-and-serves-filtered-query"
GROUP = "partition-indexes"
SERVICES = ["athena", "glue"]

_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_ROWS = {
    ("east", 2024): "1,anchor\n2,beacon\n",
    ("west", 2024): "3,cobalt\n",
    ("east", 2025): "4,delta\n5,ember\n",
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; return quietly only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_workgroup(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException" and "is not found" in err["Message"]):
            raise


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 40.0)))


def _run_sql(ctx, athena, workgroup: str, database: str, sql: str) -> dict:
    """Start ``sql`` in ``workgroup`` and poll it to a terminal state."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": database},
    )["QueryExecutionId"]
    until = _deadline(ctx, 180.0)
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > until:
            raise AssertionError(f"query {sql[:60]!r} was still {execution['Status']['State']!r}")
        time.sleep(1)


def _succeeded(execution: dict, what: str) -> None:
    status = execution["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{what} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )


def _result_rows(athena, qid: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows.extend([c.get("VarCharValue") for c in r["Data"]] for r in page["ResultSet"]["Rows"])
    return rows[1:]


def _index_descriptors(glue, database: str, table: str) -> list[dict]:
    found: list[dict] = []
    token = None
    for _ in range(10):
        kwargs = {"DatabaseName": database, "TableName": table}
        if token:
            kwargs["NextToken"] = token
        page = glue.get_partition_indexes(**kwargs)
        found.extend(page["PartitionIndexDescriptorList"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("GetPartitionIndexes kept returning a NextToken after 10 pages")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Glue partition index added to a table whose partitions Athena DDL registered backfills
    them to ACTIVE, an indexed GetPartitions expression returns exactly the matching partitions,
    and an Athena query on the filtering-enabled table reads only those partitions' rows."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-pidx-").lower()
    create = {"Bucket": bucket}
    # A bucket in us-east-1 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for (region, year), body in _ROWS.items():
        s3.put_object(Bucket=bucket, Key=f"readings/region={region}/yr={year}/part.csv",
                      Body=body.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-pidx-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _drop_workgroup(athena, w))

    database = ctx.unique_name("sim2real_xsvc_pidx_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    table = "readings"
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=table),
                             "EntityNotFoundException"))

    _succeeded(_run_sql(ctx, athena, workgroup, database, (
        f"CREATE EXTERNAL TABLE {table} (id int, label string) "
        "PARTITIONED BY (region string, yr int) "
        "ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' "
        f"LOCATION 's3://{bucket}/readings/' "
        "TBLPROPERTIES ('partition_filtering.enabled'='true')"
    )), "CREATE EXTERNAL TABLE")
    specs = " ".join(
        f"PARTITION (region='{r}', yr={y}) LOCATION 's3://{bucket}/readings/region={r}/yr={y}/'"
        for r, y in _ROWS
    )
    _succeeded(_run_sql(ctx, athena, workgroup, database,
                        f"ALTER TABLE {table} ADD {specs}"), "ALTER TABLE ADD PARTITION")

    glue.create_partition_index(
        DatabaseName=database, TableName=table,
        PartitionIndex={"IndexName": "by_year_region", "Keys": ["yr", "region"]},
    )
    until = _deadline(ctx, 240.0)
    while True:
        descriptors = _index_descriptors(glue, database, table)
        states = [d["IndexStatus"] for d in descriptors]
        if states and states[0] in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() > until:
            raise AssertionError(f"the partition index never settled; IndexStatus {states!r}")
        time.sleep(2)
    assert len(descriptors) == 1, f"GetPartitionIndexes listed {len(descriptors)} indexes: {descriptors!r}"
    index = descriptors[0]
    assert index["IndexStatus"] == "ACTIVE", (
        f"backfilling three Athena-added partitions settled at {index['IndexStatus']!r}, "
        f"BackfillErrors={index.get('BackfillErrors')!r}"
    )
    assert index["IndexName"] == "by_year_region", f"index name read back as {index['IndexName']!r}"
    keys = [(k["Name"], k["Type"]) for k in index["Keys"]]
    assert keys == [("yr", "int"), ("region", "string")], (
        f"index keys read back as {keys!r}, expected yr:int then region:string in creation order"
    )

    matched = set()
    for page in glue.get_paginator("get_partitions").paginate(
        DatabaseName=database, TableName=table, Expression="yr = 2024"
    ):
        matched.update(tuple(p["Values"]) for p in page["Partitions"])
    assert matched == {("east", "2024"), ("west", "2024")}, (
        f"GetPartitions on the indexed key yr = 2024 returned {sorted(matched)!r}"
    )

    query = _run_sql(ctx, athena, workgroup, database,
                     f"SELECT region, yr, id, label FROM {table} WHERE yr = 2024")
    _succeeded(query, "SELECT on the indexed table")
    got = sorted(tuple(r) for r in _result_rows(athena, query["QueryExecutionId"]))
    expected = sorted(
        (region, str(year), *line.split(","))
        for (region, year), body in _ROWS.items() if year == 2024
        for line in body.splitlines()
    )
    assert got == expected, f"Athena returned rows {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
