"""get-query-results-max-results-over-1000-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-max-results-over-1000-rejected"
GROUP = "query-results"
SERVICES = ["athena"]

_ROWS = 1200
_PAGE_LIMIT = 1000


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


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object Athena wrote under the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"objects left behind in the results bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _finish(athena, qid: str, ctx) -> dict:
    """Poll the execution until it leaves QUEUED/RUNNING; return its Status."""
    left = ctx.time_left()
    limit = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + limit
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} after {limit:.0f}s")
        time.sleep(1.5)


def _cells(rows: list) -> list:
    return [[d.get("VarCharValue") for d in r["Data"]] for r in rows]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetQueryResults serves at most 1000 rows a page, the header counting toward the first
    page, and refuses MaxResults 1001 with InvalidRequestException while 1000 is served.
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-pgcap-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-pgcap-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    qid = athena.start_query_execution(
        QueryString=f"SELECT n FROM UNNEST(sequence(1, {_ROWS})) AS t(n) ORDER BY n",
        WorkGroup=workgroup,
    )["QueryExecutionId"]
    assert isinstance(qid, str) and 1 <= len(qid) <= 128 and " " not in qid, (
        f"StartQueryExecution returned a malformed QueryExecutionId: {qid!r}"
    )
    status = _finish(athena, qid, ctx)
    assert status["State"] == "SUCCEEDED", f"the row generator query ended {status!r}"

    first = athena.get_query_results(QueryExecutionId=qid, MaxResults=_PAGE_LIMIT)
    first_rows = _cells(first["ResultSet"]["Rows"])
    expected_first = [["n"]] + [[str(i)] for i in range(1, _PAGE_LIMIT)]
    assert first_rows == expected_first, (
        f"page 1 at MaxResults {_PAGE_LIMIT} should be the header then 1..{_PAGE_LIMIT - 1}; got "
        f"{len(first_rows)} rows starting {first_rows[:3]!r} ending {first_rows[-2:]!r}"
    )
    token = first.get("NextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 1024, (
        f"a result longer than one page must hand back a NextToken; got {token!r}"
    )

    code, message = _refusal(lambda: athena.get_query_results(
        QueryExecutionId=qid, MaxResults=_PAGE_LIMIT + 1))
    assert (code, message) == (
        "InvalidRequestException",
        f"MaxResults is more than maximum allowed length {_PAGE_LIMIT}",
    ), f"MaxResults {_PAGE_LIMIT + 1} was refused as {code!r}: {message!r}"

    second = athena.get_query_results(QueryExecutionId=qid, MaxResults=_PAGE_LIMIT,
                                      NextToken=token)
    second_rows = _cells(second["ResultSet"]["Rows"])
    expected_second = [[str(i)] for i in range(_PAGE_LIMIT, _ROWS + 1)]
    assert second_rows == expected_second, (
        f"page 2 should hold {_PAGE_LIMIT}..{_ROWS} with no header; got {len(second_rows)} rows "
        f"starting {second_rows[:2]!r} ending {second_rows[-2:]!r}"
    )
    assert "NextToken" not in second, (
        f"the last page must carry no NextToken; got {second.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
