"""start-query-execution-query-string-over-262144-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-query-execution-query-string-over-262144-characters-rejected"
GROUP = "query-execution"
SERVICES = ["athena"]

_MAX_QUERY = 262144
_HEAD = "SELECT length('"
_TAIL = "') AS chars"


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


def _empty_then_delete(s3, bucket: str) -> None:
    """Delete the query output objects, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
            if failed:
                raise AssertionError(f"could not delete output objects: {failed[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _sized_query(total: int) -> tuple[str, int]:
    """A SELECT of exactly ``total`` characters and the literal length it reports."""
    filler = total - len(_HEAD) - len(_TAIL)
    return f"{_HEAD}{'q' * filler}{_TAIL}", filler


def _await(athena, qid: str, ctx) -> dict:
    """Poll until the execution is SUCCEEDED, FAILED or CANCELLED; return its Status."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    stop = time.monotonic() + cap
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"execution still {status['State']!r} after {cap:.0f}s")
        time.sleep(1.5)


def _executions(athena, workgroup: str, expected: str) -> set:
    """The workgroup's execution ids, read again until ``expected`` is listed."""
    stop = time.monotonic() + 60.0
    while True:
        ids = set()
        for page in athena.get_paginator("list_query_executions").paginate(WorkGroup=workgroup):
            ids.update(page.get("QueryExecutionIds", []))
        if expected in ids or time.monotonic() > stop:
            return ids
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A query string of exactly 262144 characters runs and sees its whole text, while one
    character more is refused with InvalidRequestException and starts no execution.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlen-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-qlen-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/q/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    at_limit, filler = _sized_query(_MAX_QUERY)
    assert len(at_limit) == _MAX_QUERY, f"built a {len(at_limit)}-character query"
    qid = athena.start_query_execution(QueryString=at_limit, WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    assert isinstance(qid, str) and 1 <= len(qid) <= 128 and " " not in qid, (
        f"StartQueryExecution returned a malformed QueryExecutionId: {qid!r}"
    )
    status = _await(athena, qid, ctx)
    assert status["State"] == "SUCCEEDED", f"the {_MAX_QUERY}-character query ended {status!r}"
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    values = [[d.get("VarCharValue") for d in r["Data"]] for r in rows]
    assert values == [["chars"], [str(filler)]], (
        f"the engine should measure the {filler}-character literal; got {values!r}"
    )

    over, _ = _sized_query(_MAX_QUERY + 1)
    code, message = _refused(
        lambda: athena.start_query_execution(QueryString=over, WorkGroup=workgroup)
    )
    assert (code, message) == (
        "InvalidRequestException",
        "1 validation error detected: Value at 'queryString' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_QUERY}",
    ), f"a {_MAX_QUERY + 1}-character query was refused as {code!r}: {message[-200:]!r}"

    started = _executions(athena, workgroup, qid)
    assert started == {qid}, (
        f"the workgroup should hold only the at-limit execution; it holds {len(started)} "
        f"execution(s), the at-limit one {'among them' if qid in started else 'missing'}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
