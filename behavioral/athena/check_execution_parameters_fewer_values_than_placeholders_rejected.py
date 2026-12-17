"""execution-parameters-fewer-values-than-placeholders-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-parameters-fewer-values-than-placeholders-rejected"
GROUP = "parameterized-queries"
SERVICES = ["athena"]

_SQL = "SELECT ? + ? AS total"


def _results_bucket(ctx) -> str:
    """A tagged bucket for query output, emptied and deleted at the end."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-athparam-").lower().replace("_", "-")[:63]
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def _drop() -> None:
        try:
            pages = s3.get_paginator("list_objects_v2").paginate(Bucket=name)
            for page in pages:
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _finish(ctx, athena, qid: str) -> dict:
    """Poll GetQueryExecution until the query reaches a terminal state."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query did not finish within {cap:.0f}s: {execution['Status']!r}")
        time.sleep(1.5)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rows(athena, qid: str) -> list[list[str | None]]:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A query with two positional placeholders and one ExecutionParameters value fails as a
    user error and yields no results, while the same query given two values returns their sum.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/querying-with-prepared-statements.html
    """
    athena = ctx.client("athena")
    bucket = _results_bucket(ctx)
    output = {"OutputLocation": f"s3://{bucket}/results/"}

    control = athena.start_query_execution(
        QueryString=_SQL, ExecutionParameters=["2", "3"], ResultConfiguration=output
    )["QueryExecutionId"]
    done = _finish(ctx, athena, control)
    assert done["Status"]["State"] == "SUCCEEDED", (
        f"control query did not succeed: {done['Status']!r}"
    )
    got = _rows(athena, control)
    assert got == [["total"], ["5"]], f"two bound values 2 and 3 must sum to 5, got {got!r}"

    one_value = ["2"]
    short = athena.start_query_execution(
        QueryString=_SQL, ExecutionParameters=one_value, ResultConfiguration=output
    )["QueryExecutionId"]
    failed = _finish(ctx, athena, short)
    status = failed["Status"]
    assert status["State"] == "FAILED", f"one value for two placeholders must fail, got {status!r}"
    reason = status.get("StateChangeReason") or ""
    want = (
        "INVALID_PARAMETER_USAGE: line 1:1: Incorrect number of parameters: "
        f"expected {_SQL.count('?')} but found {len(one_value)}"
    )
    assert reason == want, (
        f"StateChangeReason must be {want!r}, got {reason!r}"
    )
    err = status.get("AthenaError") or {}
    assert err.get("ErrorCategory") == 2, f"a missing value is a user error (2), got {err!r}"
    assert err.get("Retryable") is False, f"a missing value is not retryable, got {err!r}"

    code, msg = _error(lambda: athena.get_query_results(QueryExecutionId=short))
    assert (code, msg) == (
        "InvalidRequestException", "Query did not finish successfully. Final query state: FAILED"
    ), (
        f"a failed query must have no readable results, got {(code, msg)!r}"
    )

    again = athena.start_query_execution(
        QueryString=_SQL, ExecutionParameters=["2", "40"], ResultConfiguration=output
    )["QueryExecutionId"]
    restored = _finish(ctx, athena, again)
    assert restored["Status"]["State"] == "SUCCEEDED", (
        f"supplying the missing value must make the query run, got {restored['Status']!r}"
    )
    got = _rows(athena, again)
    assert got == [["total"], ["42"]], f"values 2 and 40 must sum to 42, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
