"""array-subscript-past-the-end-fails-the-query."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-subscript-past-the-end-fails-the-query"
GROUP = "query-failure"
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
    bucket = ctx.unique_name("sim2real-subscript-").lower()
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
    name = ctx.unique_name("sim2real-subscript-wg-")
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


def _terminal(ctx, athena, workgroup: str, sql: str) -> tuple[str, dict]:
    """Start ``sql`` and poll it to a terminal state: its id and final status."""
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
    return qid, status


def _single_datum(athena, qid: str) -> dict:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    assert len(rows) == 2 and len(rows[1]["Data"]) == 1, f"expected one value, got {rows!r}"
    return rows[1]["Data"][0]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ARRAY subscript one past the last element fails the query as a user error with no
    readable results, while the last index reads its element and element_at past the end is NULL.
    """
    athena = ctx.client("athena")
    workgroup = _workgroup(ctx, athena, _staging(ctx))

    last_qid, last = _terminal(ctx, athena, workgroup, "SELECT ARRAY[10, 20, 30][3] AS v")
    assert last["State"] == "SUCCEEDED", f"subscript 3 ended {last['State']!r}: {last!r}"
    assert _single_datum(athena, last_qid) == {"VarCharValue": "30"}, "subscript 3 must read 30"

    soft_qid, soft = _terminal(
        ctx, athena, workgroup, "SELECT element_at(ARRAY[10, 20, 30], 4) AS v"
    )
    assert soft["State"] == "SUCCEEDED", f"element_at past the end ended {soft['State']!r}: {soft!r}"
    soft_datum = _single_datum(athena, soft_qid)
    assert soft_datum == {}, f"element_at past the end must be NULL, got {soft_datum!r}"

    bad_qid, bad = _terminal(ctx, athena, workgroup, "SELECT ARRAY[10, 20, 30][4] AS v")
    assert bad["State"] == "FAILED", f"subscript 4 must fail the query, it ended {bad['State']!r}"
    error = bad.get("AthenaError", {})
    shape = {k: error.get(k) for k in ("ErrorCategory", "ErrorType", "Retryable")}
    # 2 is the user category; 1106 is the catalog type for an invalid function argument.
    want = {"ErrorCategory": 2, "ErrorType": 1106, "Retryable": False}
    assert shape == want, f"AthenaError was {shape!r}, expected {want!r}"

    got = _refusal(lambda: athena.get_query_results(QueryExecutionId=bad_qid))
    want_refusal = (
        "InvalidRequestException",
        f"Query did not finish successfully. Final query state: {bad['State']}",
    )
    assert got == want_refusal, f"reading the failed query's results gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
