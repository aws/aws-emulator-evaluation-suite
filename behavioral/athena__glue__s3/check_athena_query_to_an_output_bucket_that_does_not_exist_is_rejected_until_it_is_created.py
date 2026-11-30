"""athena-query-to-an-output-bucket-that-does-not-exist-is-rejected-until-it-is-created."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-query-to-an-output-bucket-that-does-not-exist-is-rejected-until-it-is-created"
GROUP = "query-results"
SERVICES = ["athena", "s3"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQueryExecution whose OutputLocation names a bucket owned by another account is refused
    synchronously with no execution recorded; the same location naming a bucket that simply does not
    exist yet is accepted, and Athena provisions exactly that bucket itself to hold the result."""
    athena = ctx.client("athena")
    good = _bucket(ctx)
    wg = _workgroup(ctx, None)

    # Positive control: the same SQL in the same workgroup with an existing, owned bucket succeeds.
    qid, ok = _query(ctx, wg, "SELECT 1",
                     ResultConfiguration={"OutputLocation": f"s3://{good}/athena-results/"})
    assert ok["Status"]["State"] == "SUCCEEDED", f"the control query ended {ok['Status']!r}"

    # Negative: a bucket name that belongs to another AWS account -- real, long-standing and
    # public, so Athena can neither adopt nor create it -- is refused before any query runs.
    foreign = "amazon-reviews-pds"
    err = _error(lambda: athena.start_query_execution(
        QueryString="SELECT 1", WorkGroup=wg,
        ResultConfiguration={"OutputLocation": f"s3://{foreign}/athena-results/"}))
    assert err == ("InvalidRequestException", f"Unable to verify/create output bucket {foreign}"), (
        f"a query writing to a bucket this account cannot verify or create was answered {err!r}")
    listed = _executions(ctx, wg)
    assert listed == [qid], f"the refused request changed the workgroup's executions to {listed!r}"

    # Auto-provision: a bucket name nobody has ever claimed is accepted; Athena creates exactly that
    # bucket on our behalf and writes the result there.
    absent = ctx.unique_name("sim2real-cflog-absent-").lower()
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(ctx, absent), "NoSuchBucket"))
    qid2, ran = _query(ctx, wg, "SELECT 1",
                       ResultConfiguration={"OutputLocation": f"s3://{absent}/athena-results/"})
    assert ran["Status"]["State"] == "SUCCEEDED", f"the auto-provisioned query ended {ran['Status']!r}"
    want = f"athena-results/{qid2}.csv"
    keys = _poll(lambda: _keys(ctx, absent, "athena-results/"), lambda ks: want in ks,
                 timeout_s=60.0, description=f"the auto-provisioned query's result object {want} lands")
    assert want in keys, f"the auto-provisioned query wrote {keys!r}, not {want!r}"


def _executions(ctx, workgroup: str) -> list[str]:
    """Every query execution id recorded for the workgroup, paginated."""
    ids: list[str] = []
    for page in ctx.client("athena").get_paginator("list_query_executions").paginate(
            WorkGroup=workgroup):
        ids += page.get("QueryExecutionIds") or []
    return sorted(ids)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx, prefix: str = "sim2real-cflog-", *, name: str | None = None) -> str:
    s3 = ctx.client("s3")
    bucket = name or ctx.unique_name(prefix).lower()
    kwargs = {}
    # us-east-1 is named for S3's region-pinned legacy default: it alone REJECTS an explicit
    # LocationConstraint, so the region is read from ctx and only that one value is special-cased.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(ctx, bucket), "NoSuchBucket"))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every version and delete marker, then the bucket; a failure raises."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    out: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return sorted(out)


def _workgroup(ctx, bucket: str | None) -> str:
    """A private workgroup, so no check depends on how `primary` is configured in this account."""
    athena = ctx.client("athena")
    name = ctx.unique_name("sim2real-cflog-wg-")
    kwargs = {}
    if bucket is not None:
        kwargs["Configuration"] = {
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"}}
    athena.create_work_group(
        Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs)
    ctx.on_cleanup(_teardown(
        lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True),
        "ResourceNotFoundException"))
    return name


_QUERY_DEADLINE_S = 180


def _query(ctx, workgroup: str, sql: str, **kwargs) -> tuple[str, dict]:
    """Start a query and poll it to a TERMINAL state. Returns (id, the QueryExecution)."""
    athena = ctx.client("athena")
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, **kwargs)[
        "QueryExecutionId"]
    execution = _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=_QUERY_DEADLINE_S, interval_s=1.0, description=f"query {qid} terminal")
    return qid, execution


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
