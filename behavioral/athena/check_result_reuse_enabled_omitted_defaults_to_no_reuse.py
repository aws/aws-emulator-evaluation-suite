"""result-reuse-enabled-omitted-defaults-to-no-reuse."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "result-reuse-enabled-omitted-defaults-to-no-reuse"
GROUP = "result-reuse"
SERVICES = ["athena"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _finish(ctx, athena, qid: str) -> dict:
    """Poll GetQueryExecution until the query reaches a terminal state; raise on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {execution['Status']['State']!r} past its deadline")
        time.sleep(1)


def _run_sql(ctx, athena, workgroup: str, sql: str, **extra) -> dict:
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, **extra)[
        "QueryExecutionId"
    ]
    assert _QID.fullmatch(qid), f"StartQueryExecution returned QueryExecutionId {qid!r}"
    execution = _finish(ctx, athena, qid)
    state = execution["Status"]["State"]
    assert state == "SUCCEEDED", (
        f"{sql!r} ended {state!r}: {execution['Status'].get('StateChangeReason')!r}"
    )
    return execution


def _reused(execution: dict):
    return execution["Statistics"]["ResultReuseInformation"]["ReusedPreviousResult"]


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A ResultReuseByAgeConfiguration sent without Enabled runs as Enabled=false: the query is
    recomputed although a reusable result exists, which the same query with Enabled=true reuses.
    """
    athena = ctx.client("athena")
    # The model marks Enabled required, so the SDK would refuse to send the request without it.
    lenient = ctx.client("athena", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-reuse-dflt-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=b"10,alpha\n20,beta\n30,gamma\n")

    workgroup = ctx.unique_name("sim2real-reuse-dflt-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
            "EngineVersion": {"SelectedEngineVersion": "Athena engine version 3"},
        },
        Tags=_TAG,
    )
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    database = ctx.unique_name("sim2real_reuse_dflt_").lower().replace("-", "_")
    _run_sql(ctx, athena, workgroup, f"CREATE DATABASE {database}")
    ctx.on_cleanup(
        lambda d=database: _run_sql(ctx, athena, workgroup, f"DROP DATABASE IF EXISTS {d} CASCADE")
    )
    _run_sql(
        ctx, athena, workgroup,
        f"CREATE EXTERNAL TABLE {database}.readings (amount int, label string) "
        f"ROW FORMAT DELIMITED FIELDS TERMINATED BY ',' LOCATION 's3://{bucket}/rows/'",
    )
    sql = f"SELECT sum(amount) AS total FROM {database}.readings"
    enabled = {"ResultReuseByAgeConfiguration": {"Enabled": True, "MaxAgeInMinutes": 60}}

    seed = _run_sql(ctx, athena, workgroup, sql, ResultReuseConfiguration=enabled)
    assert _reused(seed) is False, (
        f"the first run has no earlier result to reuse, got ReusedPreviousResult={_reused(seed)!r}"
    )

    omitted = _run_sql(
        ctx, lenient, workgroup, sql,
        ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"MaxAgeInMinutes": 60}},
    )
    recorded = omitted["ResultReuseConfiguration"]["ResultReuseByAgeConfiguration"]
    assert recorded["Enabled"] is False, (
        f"a reuse configuration without Enabled must be recorded as Enabled=false, got {recorded!r}"
    )
    assert _reused(omitted) is False, (
        "with Enabled left out the query must be recomputed, got "
        f"ReusedPreviousResult={_reused(omitted)!r}"
    )
    rows = athena.get_query_results(QueryExecutionId=omitted["QueryExecutionId"])["ResultSet"][
        "Rows"
    ]
    values = [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]
    assert values == [["total"], ["60"]], f"the recomputed query returned {values!r}"

    control = _run_sql(ctx, athena, workgroup, sql, ResultReuseConfiguration=enabled)
    assert _reused(control) is True, (
        "the identical query with Enabled=true must reuse the earlier result, got "
        f"ReusedPreviousResult={_reused(control)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
