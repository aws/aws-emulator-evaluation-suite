"""map-array-and-row-values-render-as-text."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-array-and-row-values-render-as-text"
GROUP = "result-representation"
SERVICES = ["athena"]

_ENGINE = "Athena engine version 3"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _staging(ctx) -> str:
    """A results bucket owned by this run, emptied and removed at the end."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-nestrender-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return f"s3://{bucket}/results/"


def _workgroup(ctx, athena, location: str) -> str:
    name = ctx.unique_name("sim2real-nestrender-wg-")
    athena.create_work_group(
        Name=name,
        Configuration={
            "ResultConfiguration": {"OutputLocation": location},
            "EnforceWorkGroupConfiguration": True,
            "EngineVersion": {"SelectedEngineVersion": _ENGINE},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda n=name: athena.delete_work_group(WorkGroup=n, RecursiveDeleteOption=True)
    )
    return name


def _finished(ctx, athena, workgroup: str, sql: str) -> str:
    """Start ``sql`` and poll it to a terminal state; the id of a SUCCEEDED execution."""
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} after {cap:.0f}s")
        time.sleep(1.5)
    assert status["State"] == "SUCCEEDED", (
        f"query ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return qid


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults writes a MAP as {key=value}, an ARRAY as [a, b] with a NULL element
    as null, and a named ROW as {field=value}, beside each column's container type name.
    """
    athena = ctx.client("athena")
    workgroup = _workgroup(ctx, athena, _staging(ctx))
    sql = (
        "SELECT MAP(ARRAY['k'], ARRAY['v']) AS one_entry, "
        "ARRAY[1, 2] AS two_ints, "
        "ARRAY['a b', NULL] AS with_null, "
        "CAST(ROW(7, 'x') AS ROW(id integer, note varchar)) AS named_row"
    )
    qid = _finished(ctx, athena, workgroup, sql)

    result = athena.get_query_results(QueryExecutionId=qid)
    meta = result["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
    got_types = {c["Name"]: c["Type"] for c in meta}
    want_types = {"one_entry": "map", "two_ints": "array", "with_null": "array", "named_row": "row"}
    assert got_types == want_types, f"column types were {got_types!r}, expected {want_types!r}"

    rows = result["ResultSet"]["Rows"]
    assert len(rows) == 2, f"expected the header and one data row, got {len(rows)}: {rows!r}"
    names = list(want_types)
    values = dict(zip(names, [d.get("VarCharValue") for d in rows[1]["Data"]]))
    want = {
        "one_entry": "{k=v}",
        "two_ints": "[1, 2]",
        "with_null": "[a b, null]",
        "named_row": "{id=7, note=x}",
    }
    assert values == want, f"rendered values were {values!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
