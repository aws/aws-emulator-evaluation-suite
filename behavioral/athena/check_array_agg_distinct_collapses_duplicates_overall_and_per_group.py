"""array-agg-distinct-collapses-duplicates-overall-and-per-group."""
from __future__ import annotations

import csv
import io
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-agg-distinct-collapses-duplicates-overall-and-per-group"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_FLAT = (
    "SELECT array_agg(DISTINCT x) AS xs, typeof(array_agg(DISTINCT x)) AS ty, "
    "array_sort(array_agg(DISTINCT x)) AS sorted_xs FROM (VALUES 1, 1, 2) AS t(x)"
)
_GROUPED = (
    "SELECT g, array_agg(DISTINCT s) AS ss, array_sort(array_agg(DISTINCT s)) AS sorted_ss "
    "FROM (VALUES (1, 'a'), (1, 'a'), (1, 'b'), (2, 'c')) AS t(g, s) GROUP BY 1 ORDER BY 1"
)


def _elements(text: str) -> list[str]:
    """The comma-separated elements of an array rendered as ``[e1, e2]``."""
    assert text.startswith("[") and text.endswith("]"), f"{text!r} is not a rendered array"
    inner = text[1:-1]
    return [e.strip() for e in inner.split(",")] if inner else []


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
    name = ctx.unique_name("sim2real-atha-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-atha-wg-")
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
    """array_agg(DISTINCT) keeps each value once, overall (1 and 2, typed array(integer)) and per
    GROUP BY group, and the result CSV written to the output location carries the same arrays.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)

    flat = _run(ctx, athena, workgroup, _FLAT)
    assert flat["Status"]["State"] == "SUCCEEDED", (
        f"flat query ended {flat['Status']['State']!r}: {flat['Status'].get('StateChangeReason')!r}"
    )
    res = athena.get_query_results(QueryExecutionId=flat["QueryExecutionId"])["ResultSet"]
    cols = [(c["Name"], c["Type"]) for c in res["ResultSetMetadata"]["ColumnInfo"]]
    assert cols == [("xs", "array"), ("ty", "varchar"), ("sorted_xs", "array")], (
        f"column metadata was {cols!r}"
    )
    rows = [[f.get("VarCharValue") for f in r["Data"]] for r in res["Rows"]]
    assert len(rows) == 2 and rows[0] == ["xs", "ty", "sorted_xs"], f"result rows were {rows!r}"
    xs, ty, sorted_xs = rows[1]
    assert sorted(_elements(xs)) == ["1", "2"], f"array_agg(DISTINCT x) rendered {xs!r}"
    assert ty == "array(integer)", f"typeof reported {ty!r}"
    assert sorted_xs == "[1, 2]", f"array_sort of the distinct array rendered {sorted_xs!r}"

    grouped = _run(ctx, athena, workgroup, _GROUPED)
    assert grouped["Status"]["State"] == "SUCCEEDED", (
        f"grouped query ended {grouped['Status']['State']!r}: "
        f"{grouped['Status'].get('StateChangeReason')!r}"
    )
    gres = athena.get_query_results(QueryExecutionId=grouped["QueryExecutionId"])["ResultSet"]
    grows = [[f.get("VarCharValue") for f in r["Data"]] for r in gres["Rows"]]
    assert grows[0] == ["g", "ss", "sorted_ss"], f"grouped header was {grows[0]!r}"
    per_group = [(g, sorted(_elements(ss)), srt) for g, ss, srt in grows[1:]]
    assert per_group == [("1", ["a", "b"], "[a, b]"), ("2", ["c"], "[c]")], (
        f"grouped distinct arrays were {grows[1:]!r}"
    )

    loc = urlparse(grouped["ResultConfiguration"]["OutputLocation"])
    assert loc.scheme == "s3" and loc.netloc == bucket, f"output location was {loc.geturl()!r}"
    written = list(csv.reader(io.StringIO(
        s3.get_object(Bucket=bucket, Key=loc.path[1:])["Body"].read().decode()
    )))
    assert written == grows, f"result CSV held {written!r}, GetQueryResults gave {grows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
