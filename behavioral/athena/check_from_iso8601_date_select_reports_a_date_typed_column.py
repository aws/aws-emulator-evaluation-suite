"""from-iso8601-date-select-reports-a-date-typed-column."""
from __future__ import annotations

import csv
import io
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "from-iso8601-date-select-reports-a-date-typed-column"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_SQL = (
    "SELECT from_iso8601_date('2026-12-08') AS d, "
    "typeof(from_iso8601_date('2026-12-08')) AS t"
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
    name = ctx.unique_name("sim2real-athd-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-athd-wg-")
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


def _run(ctx, athena, workgroup: str, sql: str) -> dict:
    """Start ``sql`` and poll it to a terminal state; returns the final QueryExecution."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A table-less SELECT of from_iso8601_date returns the ISO date typed date, both in the result
    set metadata and in typeof(), and the CSV Athena writes to the output location holds that row.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)

    qe = _run(ctx, athena, workgroup, _SQL)
    state = qe["Status"]["State"]
    assert state == "SUCCEEDED", (
        f"query ended {state!r}: {qe['Status'].get('StateChangeReason')!r}"
    )

    res = athena.get_query_results(QueryExecutionId=qe["QueryExecutionId"])["ResultSet"]
    cols = [(c["Name"], c["Type"]) for c in res["ResultSetMetadata"]["ColumnInfo"]]
    assert cols == [("d", "date"), ("t", "varchar")], f"column metadata was {cols!r}"
    rows = [[f.get("VarCharValue") for f in r["Data"]] for r in res["Rows"]]
    assert rows == [["d", "t"], ["2026-12-08", "date"]], f"result rows were {rows!r}"

    loc = qe["ResultConfiguration"]["OutputLocation"]
    parsed = urlparse(loc)
    assert parsed.scheme == "s3" and parsed.netloc == bucket, (
        f"output location {loc!r} is not in the workgroup's bucket"
    )
    assert parsed.path.startswith("/results/") and parsed.path.endswith(
        f"{qe['QueryExecutionId']}.csv"
    ), f"output key {parsed.path!r} is not results/<query id>.csv"
    body = s3.get_object(Bucket=bucket, Key=parsed.path[1:])["Body"].read().decode()
    written = list(csv.reader(io.StringIO(body)))
    assert written == [["d", "t"], ["2026-12-08", "date"]], f"result CSV held {written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
