"""get-query-results-max-results-above-1000-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-max-results-above-1000-rejected"
GROUP = "result-paging"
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
    bucket = ctx.unique_name("sim2real-pagecap-").lower()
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
    name = ctx.unique_name("sim2real-pagecap-wg-")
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults serves a page at MaxResults 1000, the documented ceiling, and refuses
    1001 on the same execution with an error naming the bound.
    """
    athena = ctx.client("athena")
    workgroup = _workgroup(ctx, athena, _staging(ctx))
    qid = _finished(
        ctx, athena, workgroup, "SELECT n FROM UNNEST(sequence(1, 3)) AS t(n) ORDER BY n"
    )

    page = athena.get_query_results(QueryExecutionId=qid, MaxResults=1000)
    texts = [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    assert texts == [["n"], ["1"], ["2"], ["3"]], (
        f"MaxResults 1000 must return the header and all three rows, got {texts!r}"
    )
    assert "NextToken" not in page, f"a complete page carried NextToken {page.get('NextToken')!r}"

    got = _refusal(lambda: athena.get_query_results(QueryExecutionId=qid, MaxResults=1001))
    want = ("InvalidRequestException", "MaxResults is more than maximum allowed length 1000")
    assert got == want, f"MaxResults 1001 was refused with {got!r}, expected {want!r}"

    again = athena.get_query_results(QueryExecutionId=qid, MaxResults=1000)
    retexts = [[d.get("VarCharValue") for d in r["Data"]] for r in again["ResultSet"]["Rows"]]
    assert retexts == texts, f"after the refusal the same read returned {retexts!r}, not {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
