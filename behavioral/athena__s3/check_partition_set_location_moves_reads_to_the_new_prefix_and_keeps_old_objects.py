"""partition-set-location-moves-reads-to-the-new-prefix-and-keeps-old-objects."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partition-set-location-moves-reads-to-the-new-prefix-and-keeps-old-objects"
GROUP = "ddl"
SERVICES = ["athena", "s3"]

_FIRST = {"alder": 3, "birch": 5}
_SECOND = {"cedar": 7}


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
    """``(bucket, workgroup, table)``: a bucket holding both row sets, a workgroup writing results
    there, and an external table partitioned by dt with partition dt=1 on data/dt=1/."""
    bucket = ctx.unique_name(f"sim2real-xsvc-{tag}-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="data/dt=1/part-0.csv", Body=_csv(_FIRST))
    s3.put_object(Bucket=bucket, Key="moved/part-0.csv", Body=_csv(_SECOND))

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
    """ALTER TABLE ... PARTITION SET LOCATION makes the partition read the objects under the new
    S3 prefix, and leaves the objects under its former prefix in place and unread.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/alter-table-set-location.html
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    bucket, workgroup, table = _estate(ctx, s3, athena, "athloc")
    readback = f'SELECT name, n, "$path" FROM {table.replace("`", chr(34))} WHERE dt = \'1\' ORDER BY name'

    first = [[k, str(v), f"s3://{bucket}/data/dt=1/part-0.csv"] for k, v in sorted(_FIRST.items())]
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == first, f"before the move dt=1 read {seen!r}, expected {first!r}"

    _must_succeed(ctx, athena, workgroup, (
        f"ALTER TABLE {table} PARTITION (dt='1') SET LOCATION 's3://{bucket}/moved/'"))

    moved = [[k, str(v), f"s3://{bucket}/moved/part-0.csv"] for k, v in sorted(_SECOND.items())]
    seen = _rows(athena, _must_succeed(ctx, athena, workgroup, readback))
    assert seen == moved, f"after SET LOCATION dt=1 read {seen!r}, expected {moved!r}"

    parts = _rows(athena, _must_succeed(ctx, athena, workgroup, f"SHOW PARTITIONS {table}"),
                  header=False)
    assert parts == [["dt=1"]], f"SHOW PARTITIONS returned {parts!r}, expected only dt=1"

    old = s3.get_object(Bucket=bucket, Key="data/dt=1/part-0.csv")["Body"].read()
    assert old == _csv(_FIRST), f"the former location's object now holds {old!r}"
    data = [k for k in _all_keys(s3, bucket) if not k.startswith("results/")]
    assert data == ["data/dt=1/part-0.csv", "moved/part-0.csv"], (
        f"SET LOCATION changed the data keys to {data!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
