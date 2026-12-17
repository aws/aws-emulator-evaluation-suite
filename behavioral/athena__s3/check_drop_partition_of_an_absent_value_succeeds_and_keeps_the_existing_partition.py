"""drop-partition-of-an-absent-value-succeeds-and-keeps-the-existing-partition."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "drop-partition-of-an-absent-value-succeeds-and-keeps-the-existing-partition"
GROUP = "ddl"
SERVICES = ["athena", "s3"]

_FIRST = {"alder": 3, "birch": 5}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _all_keys(s3, bucket: str) -> list[str]:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys += [o["Key"] for o in page.get("Contents", [])]
    return sorted(keys)


def _empty_and_delete(s3, bucket: str) -> None:
    for key in _all_keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _run_sql(ctx, athena, workgroup: str, sql: str) -> dict:
    """The terminal Status of one statement run in ``workgroup``."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 900.0) - 60))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return {"id": qid, **status}
        if time.monotonic() > deadline:
            raise AssertionError(f"statement still {status['State']!r} at its deadline: {sql!r}")
        time.sleep(1)


def _must_succeed(ctx, athena, workgroup: str, sql: str) -> str:
    status = _run_sql(ctx, athena, workgroup, sql)
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return status["id"]


def _rows(athena, qid: str, header: bool = True) -> list[list[str]]:
    """Result rows; a SELECT's first row is its column header, a SHOW statement's is not."""
    rows = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows += [[c.get("VarCharValue") for c in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:] if header else rows


def _csv(rows: dict[str, int]) -> bytes:
    return "".join(f"{name},{n}\n" for name, n in rows.items()).encode()


def _estate(ctx, s3, athena, tag: str) -> tuple[str, str, str]:
    """``(bucket, workgroup, table)``: a bucket holding one row set, a workgroup writing results
    there, and an external table partitioned by dt with partition dt=1 on data/dt=1/."""
    bucket = ctx.unique_name(f"sim2real-xsvc-{tag}-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="data/dt=1/part-0.csv", Body=_csv(_FIRST))

    workgroup = ctx.unique_name(f"sim2real-xsvc-{tag}-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)))

    db = ctx.unique_name(f"sim2real_xsvc_{tag}_").replace("-", "_").lower()
    _must_succeed(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    ctx.on_cleanup(lambda: _must_succeed(
        ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{db}` CASCADE"))
    table = f"`{db}`.`trees`"
    _must_succeed(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE {table} (name string, n int) PARTITIONED BY (dt string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/data/'"
    ))
    _must_succeed(ctx, athena, workgroup, f"ALTER TABLE {table} ADD PARTITION (dt='1')")
    return bucket, workgroup, table


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ALTER TABLE DROP PARTITION naming a value the table has no partition for succeeds with or
    without IF EXISTS, and the existing partition keeps serving its rows from S3.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/alter-table-drop-partition.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    bucket, workgroup, table = _estate(ctx, s3, athena, "athdrop")
    readback = f'SELECT dt, name, n FROM {table.replace("`", chr(34))} ORDER BY dt, name'
    want = [["1", k, str(v)] for k, v in sorted(_FIRST.items())]
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == want, f"the table read {seen!r}, expected {want!r}"

    for sql in (f"ALTER TABLE {table} DROP PARTITION (dt='9')",
                f"ALTER TABLE {table} DROP IF EXISTS PARTITION (dt='9')"):
        status = _run_sql(ctx, athena, workgroup, sql)
        assert (status["State"], status.get("AthenaError")) == ("SUCCEEDED", None), (
            f"{sql!r} ended {status['State']!r} with AthenaError {status.get('AthenaError')!r}"
        )
        parts = _rows(athena, _must_succeed(ctx, athena, workgroup, f"SHOW PARTITIONS {table}"),
                      header=False)
        assert parts == [["dt=1"]], f"after {sql!r} SHOW PARTITIONS returned {parts!r}"
        seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
        assert seen == want, f"after {sql!r} the table read {seen!r}, expected {want!r}"

    # Control: the same statement naming the partition that exists does drop it.
    _must_succeed(ctx, athena, workgroup, f"ALTER TABLE {table} DROP PARTITION (dt='1')")
    parts = _rows(athena, _must_succeed(ctx, athena, workgroup, f"SHOW PARTITIONS {table}"),
                  header=False)
    assert parts == [], f"after dropping dt=1 SHOW PARTITIONS returned {parts!r}"
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == [], f"with no partition left the table read {seen!r}"
    kept = s3.get_object(Bucket=bucket, Key="data/dt=1/part-0.csv")["Body"].read()
    assert kept == _csv(_FIRST), f"the dropped partition's object now holds {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
