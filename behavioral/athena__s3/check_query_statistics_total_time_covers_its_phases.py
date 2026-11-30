"""query-statistics-total-time-covers-its-phases."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-statistics-total-time-covers-its-phases"
GROUP = "query-execution"
SERVICES = ['athena', 's3']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A finished query's TotalExecutionTimeInMillis is at least the sum of its queue, engine and
    service-processing phases, which it is documented to include.
    """
    bucket = _bucket(ctx)
    wg = _workgroup(ctx, bucket)

    qid, execution = _query(ctx, wg, "SELECT 1 AS one")
    assert execution["Status"]["State"] == "SUCCEEDED", execution["Status"]
    st = execution["Statistics"]
    parts = {k: st.get(k, 0) for k in ("QueryQueueTimeInMillis", "EngineExecutionTimeInMillis",
                                       "ServiceProcessingTimeInMillis")}
    assert st["TotalExecutionTimeInMillis"] >= sum(parts.values()), (
        f"TotalExecutionTimeInMillis={st['TotalExecutionTimeInMillis']} is less than its phases {parts!r}")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
