"""views-over-a-table-project-iso8601-date-and-truncated-timestamp."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "views-over-a-table-project-iso8601-date-and-truncated-timestamp"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_UIDS = ("v-a", "v-b", "v-c")
_ZONED_REFUSAL = re.compile(
    r"^Invalid column type for column ts: Unsupported Hive type: timestamp\(3\) with time zone$"
)


def _wait_budget(ctx, floor_s: float = 30.0, cap_s: float = 240.0) -> float:
    """Seconds one wait may take: what the runner leaves, kept between a floor and a cap."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 20.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object the queries wrote, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _own_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-athv-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-athv-wg-")
    athena.create_work_group(
        Name=name,
        Description="sim2real query workgroup",
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda w=name: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )
    return name


def _run(ctx, athena, workgroup: str, sql: str, database: str | None = None) -> dict:
    """Start ``sql`` and poll it to a terminal state; returns the final QueryExecution."""
    kwargs = {"QueryString": sql, "WorkGroup": workgroup}
    if database:
        kwargs["QueryExecutionContext"] = {"Database": database}
    qid = athena.start_query_execution(**kwargs)["QueryExecutionId"]
    assert _QID.match(qid), f"QueryExecutionId {qid!r} is not a UUID"
    budget = _wait_budget(ctx)
    stop = time.monotonic() + budget
    while True:
        qe = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if qe["Status"]["State"] in _DONE:
            return qe
        if time.monotonic() > stop:
            raise AssertionError(
                f"query stayed {qe['Status']['State']!r} for {budget:.0f}s: {sql!r}"
            )
        time.sleep(1)


def _ok(ctx, athena, workgroup: str, sql: str, database: str | None = None) -> dict:
    qe = _run(ctx, athena, workgroup, sql, database)
    assert qe["Status"]["State"] == "SUCCEEDED", (
        f"{sql!r} ended {qe['Status']['State']!r}: {qe['Status'].get('StateChangeReason')!r}"
    )
    return qe


def _rows(athena, qe: dict) -> list[list[str | None]]:
    rs = athena.get_query_results(QueryExecutionId=qe["QueryExecutionId"])["ResultSet"]
    return [[f.get("VarCharValue") for f in r["Data"]] for r in rs["Rows"]]


def _typed(athena, qe: dict) -> list[tuple[str, str]]:
    rs = athena.get_query_results(QueryExecutionId=qe["QueryExecutionId"])["ResultSet"]
    return [(c["Name"], c["Type"]) for c in rs["ResultSetMetadata"]["ColumnInfo"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A view adding from_iso8601_date returns every base row with that date typed date; a view
    column of date_trunc over from_iso8601_timestamp is refused as a zoned Hive type, while its cast
    to timestamp serves the day's midnight; SHOW VIEWS lists only the two views created.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)
    body = "".join(f'{{"uid":"{u}"}}\n' for u in _UIDS).encode()
    s3.put_object(Bucket=bucket, Key="flat/rows.json", Body=body)

    db = ctx.unique_name("sim2real_athv_db_")
    ctx.on_cleanup(
        lambda d=db: _ok(ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{d}` CASCADE")
    )
    _ok(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    _ok(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE `{db}`.`flat` (`uid` string) "
        "ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe' "
        f"LOCATION 's3://{bucket}/flat/'"
    ))

    _ok(ctx, athena, workgroup, (
        "CREATE VIEW day_view AS SELECT uid, from_iso8601_date('2026-12-08') AS dt FROM flat"
    ), db)
    day = _ok(ctx, athena, workgroup, (
        "SELECT uid, dt, typeof(dt) AS ty FROM day_view ORDER BY uid"
    ), db)
    assert _typed(athena, day) == [("uid", "varchar"), ("dt", "date"), ("ty", "varchar")], (
        f"day_view column metadata was {_typed(athena, day)!r}"
    )
    want_day = [["uid", "dt", "ty"]] + [[u, "2026-12-08", "date"] for u in sorted(_UIDS)]
    assert _rows(athena, day) == want_day, f"day_view returned {_rows(athena, day)!r}"

    zoned_sql = (
        "CREATE VIEW zoned_view AS SELECT uid, "
        "date_trunc('day', from_iso8601_timestamp('2026-12-08T13:45:10Z')) AS ts FROM flat"
    )
    zoned = _run(ctx, athena, workgroup, zoned_sql, db)
    status = zoned["Status"]
    assert status["State"] == "FAILED", f"a zoned-timestamp view column ended {status['State']!r}"
    assert _ZONED_REFUSAL.fullmatch(status.get("StateChangeReason") or ""), (
        f"the zoned view was refused with {status.get('StateChangeReason')!r}"
    )

    _ok(ctx, athena, workgroup, (
        "CREATE VIEW trunc_view AS SELECT uid, CAST(date_trunc('day', "
        "from_iso8601_timestamp('2026-12-08T13:45:10Z')) AS timestamp) AS ts FROM flat"
    ), db)
    trunc = _ok(ctx, athena, workgroup, (
        "SELECT uid, ts, typeof(ts) AS ty FROM trunc_view ORDER BY uid"
    ), db)
    assert _typed(athena, trunc) == [("uid", "varchar"), ("ts", "timestamp"), ("ty", "varchar")], (
        f"trunc_view column metadata was {_typed(athena, trunc)!r}"
    )
    want_trunc = [["uid", "ts", "ty"]] + [
        [u, "2026-12-08 00:00:00.000", "timestamp(3)"] for u in sorted(_UIDS)
    ]
    assert _rows(athena, trunc) == want_trunc, f"trunc_view returned {_rows(athena, trunc)!r}"

    views = _ok(ctx, athena, workgroup, f"SHOW VIEWS IN {db}")
    listed = sorted(r[0] for r in _rows(athena, views))
    assert listed == ["day_view", "trunc_view"], f"SHOW VIEWS listed {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
