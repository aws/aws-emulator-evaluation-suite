"""duckdb-result-stream-own-bucket-results-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duckdb-result-stream-own-bucket-results-rejected"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY = "SELECT 42 AS answer"
_DUCKDB = {"SelectedEngineVersion": "DuckDB"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object version left in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _run_select(ctx, athena, workgroup: str) -> str:
    """Run the SELECT in ``workgroup`` and return its id once it has SUCCEEDED."""
    query_id = athena.start_query_execution(QueryString=_QUERY, WorkGroup=workgroup)[
        "QueryExecutionId"]
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] not in ("QUEUED", "RUNNING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"query in {workgroup!r} still {status['State']!r} at the deadline")
        time.sleep(2)
    assert status["State"] == "SUCCEEDED", f"the SELECT in {workgroup!r} ended {status!r}"
    return query_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """GetQueryResultStream is refused for a DuckDB query whose results went to the caller's own
    bucket, which GetQueryResults still reads, while the same SELECT under managed results streams.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-query-results-read.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-arrow-out-").lower()
    create = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    managed = ctx.unique_name("sim2real-behav-arrow-mgd-")
    athena.create_work_group(
        Name=managed,
        Configuration={"EngineVersion": _DUCKDB, "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=managed, RecursiveDeleteOption=True))

    own = ctx.unique_name("sim2real-behav-arrow-own-")
    location = f"s3://{bucket}/results/"
    athena.create_work_group(
        Name=own,
        Configuration={"EngineVersion": _DUCKDB, "PublishCloudWatchMetricsEnabled": False,
                       "ResultConfiguration": {"OutputLocation": location}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=own, RecursiveDeleteOption=True))

    control_id = _run_select(ctx, athena, managed)
    control = athena.get_query_result_stream(QueryExecutionId=control_id)
    control_body = control["Body"].read()
    assert control.get("ContentType") == "application/vnd.apache.arrow.stream", (
        f"the managed-results stream answered ContentType {control.get('ContentType')!r}"
    )
    assert control_body[:4] == b"\xff\xff\xff\xff", (
        f"the managed-results stream opens with {control_body[:8].hex()!r}"
    )

    own_id = _run_select(ctx, athena, own)
    execution = athena.get_query_execution(QueryExecutionId=own_id)["QueryExecution"]
    output = execution.get("ResultConfiguration", {}).get("OutputLocation", "")
    assert output.startswith(location), (
        f"the own-bucket query wrote to {output!r}, not under {location!r}"
    )

    got = _refusal(lambda: athena.get_query_result_stream(QueryExecutionId=own_id))
    expected = ("InvalidRequestException",
                "GetQueryResultStream is supported only for queries that run on DuckDB in a "
                "workgroup with managed query results enabled. Use GetQueryResults instead.")
    assert got == expected, f"streaming the own-bucket result answered {got!r}, expected {expected!r}"

    rows = athena.get_query_results(QueryExecutionId=own_id)["ResultSet"]["Rows"]
    values = [[d.get("VarCharValue") for d in r["Data"]] for r in rows]
    assert values == [["answer"], ["42"]], f"GetQueryResults on the own-bucket query gave {values!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
