"""integer-addition-overflow-fails-the-query."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integer-addition-overflow-fails-the-query"
GROUP = "sql-errors"
SERVICES = ['athena', 's3']

_OVERFLOW = ("NUMERIC_VALUE_OUT_OF_RANGE", "integer addition overflow: 2147483647 + 1")


@tags('axis:rejection', 'cap:c1', 'concern:data-plane', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """Adding 1 to the largest INTEGER fails with a numeric out-of-range error instead of returning
    a widened value; the same sum on BIGINT operands succeeds.
    """
    bucket = _bucket(ctx)
    wg = _workgroup(ctx, bucket)

    _, rows = _select(ctx, wg, "SELECT CAST(2147483647 AS bigint) + 1 AS ok")
    assert rows == [["2147483648"]], f"the bigint control gave {rows!r}"
    _, execution = _query(ctx, wg, "SELECT 2147483647 + 1 AS o")
    status = execution["Status"]
    assert status["State"] == "FAILED", (
        f"integer 2147483647 + 1 ended {status['State']!r}; it must fail with an overflow")
    reason = status.get("StateChangeReason")
    expected_reason = f"{_OVERFLOW[0]}: {_OVERFLOW[1]}"
    assert reason == expected_reason, f"expected {expected_reason!r}, got {reason!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx, prefix: str = "sim2real-behav-athena-") -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix).lower()
    kwargs = {}
    # us-east-1 alone rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every version and delete marker, then the bucket. A failure raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _workgroup(ctx, bucket: str) -> str:
    """A private workgroup whose results land in the check's own bucket."""
    athena = ctx.client("athena")
    name = ctx.unique_name("sim2real-behav-wg-")
    athena.create_work_group(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"}})
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    return name


def _query(ctx, workgroup: str, sql: str, **kwargs) -> tuple[str, dict]:
    """Start a query and poll it to a TERMINAL state. Returns (id, the QueryExecution)."""
    athena = ctx.client("athena")
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, **kwargs)[
        "QueryExecutionId"]
    execution = _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=120, interval_s=1.0, description=f"query {qid} terminal")
    return qid, execution


def _result(ctx, qid: str) -> tuple[list[dict], list[list]]:
    """(ColumnInfo, every row including the header row) of a finished query, paginated."""
    rows: list[list] = []
    columns: list[dict] = []
    for page in ctx.client("athena").get_paginator("get_query_results").paginate(
            QueryExecutionId=qid):
        columns = columns or page["ResultSet"]["ResultSetMetadata"]["ColumnInfo"]
        rows += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return columns, rows


def _select(ctx, workgroup: str, sql: str, **kwargs) -> tuple[list[dict], list[list]]:
    """A statement that must SUCCEED: (ColumnInfo, the rows after the header row)."""
    qid, execution = _query(ctx, workgroup, sql, **kwargs)
    status = execution["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}")
    columns, rows = _result(ctx, qid)
    return columns, rows[1:]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
