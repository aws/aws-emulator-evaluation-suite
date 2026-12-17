"""athena-drop-partition-leaves-the-glue-index-active-and-drops-the-partition-from-indexed-reads."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "athena-drop-partition-leaves-the-glue-index-active-and-drops-the-partition-from-indexed-reads"
)
GROUP = "partition-indexes"
SERVICES = ["athena", "glue"]

_OVER = ("SUCCEEDED", "FAILED", "CANCELLED")
_DATA = {"2023-01-05": "10,red\n", "2023-01-06": "11,green\n12,blue\n", "2023-02-01": "13,gold\n"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _bucket_gone(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        listed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _workgroup_gone(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException" and "is not found" in err["Message"]):
            raise


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 40.0)))


def _sql(ctx, athena, workgroup: str, database: str, text: str) -> str:
    """Run ``text`` to completion, require SUCCEEDED and return its execution id."""
    qid = athena.start_query_execution(
        QueryString=text, WorkGroup=workgroup,
        QueryExecutionContext={"Catalog": "AwsDataCatalog", "Database": database},
    )["QueryExecutionId"]
    stop = _stop_at(ctx, 180.0)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in _OVER:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text[:60]!r} was still {status['State']!r} at its limit")
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", (
        f"{text[:60]!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return qid


def _selected(athena, qid: str) -> list[tuple]:
    rows: list[tuple] = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows.extend(tuple(c.get("VarCharValue") for c in r["Data"]) for r in page["ResultSet"]["Rows"])
    return sorted(rows[1:])


def _matching(glue, database: str, table: str, expression: str) -> set[str]:
    days: set[str] = set()
    for page in glue.get_paginator("get_partitions").paginate(
        DatabaseName=database, TableName=table, Expression=expression
    ):
        days.update(p["Values"][0] for p in page["Partitions"])
    return days


def _index_state(glue, database: str, table: str) -> list[tuple[str, str]]:
    found = glue.get_partition_indexes(DatabaseName=database, TableName=table)
    assert "NextToken" not in found, "GetPartitionIndexes paged a table holding one index"
    return [(d["IndexName"], d["IndexStatus"]) for d in found["PartitionIndexDescriptorList"]]


def _expected(days) -> list[tuple]:
    return sorted((d, *line.split(",")) for d in days for line in _DATA[d].splitlines())


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Athena ALTER TABLE DROP PARTITION on a table with an ACTIVE Glue partition index keeps the
    index ACTIVE, removes the partition from an indexed GetPartitions range expression, and a
    query over the same range no longer reads its rows."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-pdp-").lower()
    made = {"Bucket": bucket}
    # A bucket in us-east-1 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_teardown(lambda b=bucket: _bucket_gone(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for day, body in _DATA.items():
        s3.put_object(Bucket=bucket, Key=f"events/dt={day}/rows.csv", Body=body.encode())

    workgroup = ctx.unique_name("sim2real-xsvc-pdp-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/res/"},
                       "EnforceWorkGroupConfiguration": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda w=workgroup: _workgroup_gone(athena, w))

    database = ctx.unique_name("sim2real_xsvc_pdp_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    table = "events"
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name=table),
                             "EntityNotFoundException"))

    _sql(ctx, athena, workgroup, database, (
        f"CREATE EXTERNAL TABLE {table} (n int, colour string) PARTITIONED BY (dt string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/events/' "
        "TBLPROPERTIES ('partition_filtering.enabled'='true')"
    ))
    adds = " ".join(f"PARTITION (dt='{d}') LOCATION 's3://{bucket}/events/dt={d}/'" for d in _DATA)
    _sql(ctx, athena, workgroup, database, f"ALTER TABLE {table} ADD {adds}")
    glue.create_partition_index(DatabaseName=database, TableName=table,
                                PartitionIndex={"IndexName": "by_dt", "Keys": ["dt"]})
    stop = _stop_at(ctx, 240.0)
    while True:
        state = _index_state(glue, database, table)
        if state and state[0][1] in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the index never settled; GetPartitionIndexes read {state!r}")
        time.sleep(2)
    assert state == [("by_dt", "ACTIVE")], f"the index settled as {state!r}"

    january = "dt >= '2023-01-01' AND dt < '2023-02-01'"
    before = _matching(glue, database, table, january)
    assert before == {"2023-01-05", "2023-01-06"}, f"the January range matched {sorted(before)!r}"

    _sql(ctx, athena, workgroup, database, f"ALTER TABLE {table} DROP PARTITION (dt='2023-01-05')")

    after = _matching(glue, database, table, january)
    assert after == {"2023-01-06"}, f"after the drop the January range matched {sorted(after)!r}"
    every = _matching(glue, database, table, "dt >= '2023-01-01'")
    assert every == {"2023-01-06", "2023-02-01"}, f"the open range matched {sorted(every)!r}"
    assert _index_state(glue, database, table) == [("by_dt", "ACTIVE")], (
        "dropping a partition changed the index state"
    )

    qid = _sql(ctx, athena, workgroup, database,
               f"SELECT dt, CAST(n AS varchar), colour FROM {table} WHERE {january}")
    got = _selected(athena, qid)
    assert got == _expected(["2023-01-06"]), (
        f"the January query read {got!r}, expected only the remaining day's rows"
    )
    objects = s3.list_objects_v2(Bucket=bucket, Prefix="events/dt=2023-01-05/").get("KeyCount")
    assert objects == 1, f"the dropped partition's S3 prefix holds {objects!r} objects, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
