"""integer-partition-projection-custom-template-serves-the-one-object."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integer-partition-projection-custom-template-serves-the-one-object"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_ROW = b'{"uid":"proj-row-1"}\n'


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
    name = ctx.unique_name("sim2real-athp-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-athp-wg-")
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Integer projections with a custom storage.location.template find the one object under
    proj/2026/12/08/ with no registered partition: unfiltered and matching filters return its row,
    another day returns none and scans 0 bytes, and SHOW PARTITIONS lists nothing.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)
    s3.put_object(Bucket=bucket, Key="proj/2026/12/08/a.json", Body=_ROW)

    db = ctx.unique_name("sim2real_athp_db_")
    ctx.on_cleanup(
        lambda d=db: _ok(ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{d}` CASCADE")
    )
    _ok(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    _ok(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE `{db}`.`events` (`uid` string) "
        "PARTITIONED BY (`year` string, `month` string, `day` string) "
        "ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe' "
        f"LOCATION 's3://{bucket}/proj/' "
        "TBLPROPERTIES ("
        "'projection.enabled'='true', "
        "'projection.year.type'='integer', 'projection.year.range'='2026,2026', "
        "'projection.month.type'='integer', 'projection.month.range'='1,12', "
        "'projection.month.digits'='2', "
        "'projection.day.type'='integer', 'projection.day.range'='1,31', "
        "'projection.day.digits'='2', "
        f"'storage.location.template'='s3://{bucket}/proj/${{year}}/${{month}}/${{day}}/')"
    ))

    everything = _ok(ctx, athena, workgroup, "SELECT uid, year, month, day FROM events", db)
    assert _rows(athena, everything) == [
        ["uid", "year", "month", "day"], ["proj-row-1", "2026", "12", "08"],
    ], f"unfiltered SELECT returned {_rows(athena, everything)!r}"
    scanned = everything["Statistics"]["DataScannedInBytes"]
    assert scanned == len(_ROW), (
        f"unfiltered scan read {scanned!r} bytes, the object is {len(_ROW)}"
    )

    hit = _ok(ctx, athena, workgroup, (
        "SELECT uid FROM events WHERE year = '2026' AND month = '12' AND day = '08'"
    ), db)
    assert _rows(athena, hit) == [["uid"], ["proj-row-1"]], (
        f"the matching partition filter returned {_rows(athena, hit)!r}"
    )
    hit_scanned = hit["Statistics"]["DataScannedInBytes"]
    assert hit_scanned == len(_ROW), f"matching filter read {hit_scanned!r} bytes, not {len(_ROW)}"

    miss = _ok(ctx, athena, workgroup, (
        "SELECT uid FROM events WHERE year = '2026' AND month = '12' AND day = '09'"
    ), db)
    assert _rows(athena, miss) == [["uid"]], f"another day returned {_rows(athena, miss)!r}"
    miss_scanned = miss["Statistics"]["DataScannedInBytes"]
    assert miss_scanned == 0, f"another day read {miss_scanned!r} bytes, expected 0"

    shown = _ok(ctx, athena, workgroup, f"SHOW PARTITIONS `{db}`.`events`")
    assert _rows(athena, shown) == [], f"SHOW PARTITIONS listed {_rows(athena, shown)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
