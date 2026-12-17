"""execution-parameters-count-mismatch-fails-the-query."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-parameters-count-mismatch-fails-the-query"
GROUP = "query-execution"
SERVICES = ["athena"]

_SQL = "SELECT ? AS label, ? * 3 AS tripled"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    """Delete what the queries wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            bad = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if bad:
                raise AssertionError(f"result objects were not deleted: {bad[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _settle(athena, qid: str, ctx) -> dict:
    """Poll the execution to a terminal state and return its Status."""
    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    end = time.monotonic() + budget
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"execution still {status['State']!r} after {budget:.0f}s")
        time.sleep(1.5)


def _run(athena, workgroup: str, params: list, ctx) -> tuple[str, list, list]:
    """Start the parameterized query, wait, and return its id, column types and data cells."""
    qid = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=workgroup, ExecutionParameters=params
    )["QueryExecutionId"]
    assert isinstance(qid, str) and 1 <= len(qid) <= 128 and " " not in qid, (
        f"StartQueryExecution returned a malformed QueryExecutionId: {qid!r}"
    )
    status = _settle(athena, qid, ctx)
    assert status["State"] == "SUCCEEDED", f"parameters {params!r} ended {status!r}"
    result = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]
    types = [(c["Name"], c["Type"]) for c in result["ResultSetMetadata"]["ColumnInfo"]]
    cells = [[d.get("VarCharValue") for d in r["Data"]] for r in result["Rows"]]
    return qid, types, cells


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ExecutionParameters bind in order to the ? placeholders of an ad hoc query, and a list
    with fewer values than placeholders fails that query as a user error (category 2, type 1100).
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xparam-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xparam-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/r/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    first_id, types, cells = _run(athena, workgroup, ["'north'", "14"], ctx)
    assert types == [("label", "varchar"), ("tripled", "integer")], (
        f"bound literals should type the columns varchar and integer; got {types!r}"
    )
    assert cells == [["label", "tripled"], ["north", "42"]], (
        f"the values should bind to the placeholders in order; got {cells!r}"
    )

    short_id = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=workgroup, ExecutionParameters=["'north'"]
    )["QueryExecutionId"]
    assert isinstance(short_id, str) and 1 <= len(short_id) <= 128 and " " not in short_id, (
        f"StartQueryExecution returned a malformed QueryExecutionId: {short_id!r}"
    )
    short = _settle(athena, short_id, ctx)
    athena_error = short.get("AthenaError", {})
    observed = (short["State"], athena_error.get("ErrorCategory"), athena_error.get("ErrorType"),
                short.get("StateChangeReason"))
    reason = (
        "INVALID_PARAMETER_USAGE: line 1:1: Incorrect number of parameters: "
        "expected 2 but found 1"
    )
    assert observed == ("FAILED", 2, 1100, reason), (
        f"one value for two placeholders should fail the query as a user error; got {observed!r}"
    )

    second_id, _, swapped = _run(athena, workgroup, ["'south'", "5"], ctx)
    assert second_id != first_id, "a second parameter list must start a new execution"
    assert swapped == [["label", "tripled"], ["south", "15"]], (
        f"a new parameter list should yield its own row; got {swapped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
