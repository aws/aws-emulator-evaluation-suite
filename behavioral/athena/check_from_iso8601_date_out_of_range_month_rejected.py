"""from-iso8601-date-out-of-range-month-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "from-iso8601-date-out-of-range-month-rejected"
GROUP = "query-execution"
SERVICES = ["athena"]

_QID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DONE = ("SUCCEEDED", "FAILED", "CANCELLED")
_BAD_REASON = re.compile(
    r'^INVALID_FUNCTION_ARGUMENT: Cannot parse "2026-13-08": '
    r"Value 13 for monthOfYear must be in the range \[1,12\]$"
)


def _sql(text: str) -> str:
    return f"SELECT from_iso8601_date('{text}') AS d"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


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
    name = ctx.unique_name("sim2real-athr-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _own_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-athr-wg-")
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


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """from_iso8601_date of an ISO date with month 13 fails the query with the month-range reason
    and leaves no results to read, while the same date in month 12 succeeds in the same workgroup.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    workgroup = _own_workgroup(ctx, athena, bucket)

    good = _run(ctx, athena, workgroup, _sql("2026-12-08"))
    assert good["Status"]["State"] == "SUCCEEDED", (
        f"the legal date ended {good['Status']['State']!r}: "
        f"{good['Status'].get('StateChangeReason')!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=good["QueryExecutionId"])["ResultSet"]["Rows"]
    assert [[f.get("VarCharValue") for f in r["Data"]] for r in rows] == [["d"], ["2026-12-08"]], (
        f"the legal date returned {rows!r}"
    )

    bad = _run(ctx, athena, workgroup, _sql("2026-13-08"))
    status = bad["Status"]
    assert status["State"] == "FAILED", f"month 13 ended {status['State']!r}, expected 'FAILED'"
    reason = status.get("StateChangeReason") or ""
    assert _BAD_REASON.fullmatch(reason), f"month 13 failed with {reason!r}"
    err = status.get("AthenaError", {})
    graded = (err.get("ErrorCategory"), err.get("ErrorType"), err.get("Retryable"))
    assert graded == (2, 1106, False), f"AthenaError was {err!r}"

    bad_id = bad["QueryExecutionId"]
    got = _refusal(lambda: athena.get_query_results(QueryExecutionId=bad_id))
    assert got == (
        "InvalidRequestException", "Query did not finish successfully. Final query state: FAILED"
    ), (
        f"reading results of the failed query gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
