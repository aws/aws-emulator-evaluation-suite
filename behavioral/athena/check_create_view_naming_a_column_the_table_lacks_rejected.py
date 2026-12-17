"""create-view-naming-a-column-the-table-lacks-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-view-naming-a-column-the-table-lacks-rejected"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_DATA = b'{"uid":"m-1","region_code":"north"}\n'
_VIEW = "CREATE VIEW coded AS SELECT uid, region_code FROM base"
_MISSING = re.compile(r"^line 1:34: Column 'region_code' cannot be resolved$")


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
    name = ctx.unique_name("sim2real-athm-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-athm-wg-")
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


def _views(ctx, athena, workgroup: str, db: str) -> list[str]:
    shown = _ok(ctx, athena, workgroup, f"SHOW VIEWS IN {db}")
    return sorted(r[0] for r in _rows(athena, shown))


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CREATE VIEW selecting a column its base table lacks fails and registers no view; once the
    table gains that column the identical statement succeeds and the view serves the stored value.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)
    s3.put_object(Bucket=bucket, Key="base/rows.json", Body=_DATA)

    db = ctx.unique_name("sim2real_athm_db_")
    ctx.on_cleanup(
        lambda d=db: _ok(ctx, athena, workgroup, f"DROP DATABASE IF EXISTS `{d}` CASCADE")
    )
    _ok(ctx, athena, workgroup, f"CREATE DATABASE `{db}`")
    _ok(ctx, athena, workgroup, (
        f"CREATE EXTERNAL TABLE `{db}`.`base` (`uid` string) "
        "ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe' "
        f"LOCATION 's3://{bucket}/base/'"
    ))
    _ok(ctx, athena, workgroup, "CREATE VIEW plain AS SELECT uid FROM base", db)
    assert _views(ctx, athena, workgroup, db) == ["plain"], "the control view is not listed"

    refused = _run(ctx, athena, workgroup, _VIEW, db)
    status = refused["Status"]
    assert status["State"] == "FAILED", f"the view over a missing column ended {status['State']!r}"
    reason = status.get("StateChangeReason") or ""
    assert _MISSING.fullmatch(reason), f"the view over a missing column failed with {reason!r}"
    listed = _views(ctx, athena, workgroup, db)
    assert listed == ["plain"], f"after the refused CREATE VIEW, SHOW VIEWS listed {listed!r}"

    _ok(ctx, athena, workgroup, f"ALTER TABLE `{db}`.`base` ADD COLUMNS (`region_code` string)")
    _ok(ctx, athena, workgroup, _VIEW, db)
    listed = _views(ctx, athena, workgroup, db)
    assert listed == ["coded", "plain"], f"after the restore, SHOW VIEWS listed {listed!r}"
    served = _rows(athena, _ok(ctx, athena, workgroup, "SELECT uid, region_code FROM coded", db))
    assert served == [["uid", "region_code"], ["m-1", "north"]], f"the view served {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
