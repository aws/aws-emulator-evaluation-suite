"""null-datum-carries-no-varchar-value-for-every-type."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "null-datum-carries-no-varchar-value-for-every-type"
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
    bucket = ctx.unique_name("sim2real-nulldatum-").lower()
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
    name = ctx.unique_name("sim2real-nulldatum-wg-")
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
    """A SQL NULL of any type comes back from GetQueryResults as a Datum with no VarCharValue,
    while an empty string keeps VarCharValue '' and so stays distinct from NULL.
    """
    athena = ctx.client("athena")
    workgroup = _workgroup(ctx, athena, _staging(ctx))
    nulls = {
        "n_varchar": "varchar",
        "n_bigint": "bigint",
        "n_double": "double",
        "n_boolean": "boolean",
        "n_date": "date",
        "n_array": "array(integer)",
        "n_map": "map(varchar, integer)",
    }
    projections = [f"CAST(NULL AS {t}) AS {c}" for c, t in nulls.items()]
    projections += ["'' AS empty_text", "'z' AS one_char"]
    qid = _finished(ctx, athena, workgroup, "SELECT " + ", ".join(projections))

    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    assert len(rows) == 2, f"expected the header and one data row, got {len(rows)}: {rows!r}"
    names = list(nulls) + ["empty_text", "one_char"]
    header = [d.get("VarCharValue") for d in rows[0]["Data"]]
    assert header == names, f"header row was {header!r}, expected {names!r}"
    data = rows[1]["Data"]
    assert len(data) == len(names), f"data row holds {len(data)} datums, expected {len(names)}"
    cells = dict(zip(names, data))
    not_empty = {c: cells[c] for c in nulls if cells[c] != {}}
    assert not not_empty, f"NULL columns must be empty Datums; these carried members: {not_empty!r}"
    assert cells["empty_text"] == {"VarCharValue": ""}, (
        f"the empty string must be VarCharValue '', got {cells['empty_text']!r}"
    )
    assert cells["one_char"] == {"VarCharValue": "z"}, (
        f"the one-character control must be VarCharValue 'z', got {cells['one_char']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
