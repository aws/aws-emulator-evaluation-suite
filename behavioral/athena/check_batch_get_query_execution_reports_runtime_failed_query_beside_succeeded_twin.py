"""batch-get-query-execution-reports-runtime-failed-query-beside-succeeded-twin."""
from __future__ import annotations

import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-query-execution-reports-runtime-failed-query-beside-succeeded-twin"
GROUP = "error-semantics"
SERVICES = ["athena"]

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


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _wait_for(athena, query_id: str, want: str, budget_s: float, cap_s: float) -> None:
    """Poll the query until it reaches ``want``; any other end raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"][
            "State"
        ]
        if state == want:
            return
        if time.monotonic() > deadline:
            if budget_s < cap_s and state not in ("SUCCEEDED", "FAILED", "CANCELLED"):
                raise TimeoutError(
                    f"query never reached {want}; last seen {state!r}: the run budget ended "
                    "first; not graded"
                )
            raise AssertionError(f"query never reached {want}; last seen {state!r}")
        time.sleep(1.5)


def _head_status(s3, bucket: str, key: str) -> str:
    """'present' when the object exists, else the HeadObject error code."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One BatchGetQueryExecution reports a query that fails at run time as FAILED with a USER-class
    AthenaError, beside its succeeded twin, matching GetQueryExecution; only the twin writes results.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_BatchGetQueryExecution.html
    Reference: https://docs.aws.amazon.com/athena/latest/ug/error-reference.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-athq-res-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athq-wg-")
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real runtime failure reporting",
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/runs/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    )

    good_id = athena.start_query_execution(
        QueryString="SELECT 6 * 7 AS answer", WorkGroup=workgroup
    )["QueryExecutionId"]
    bad_id = athena.start_query_execution(
        QueryString="SELECT 6 / (7 - 7) AS answer", WorkGroup=workgroup
    )["QueryExecutionId"]

    _wait_for(athena, good_id, "SUCCEEDED", _budget_s(ctx, 240.0, 60), 240.0)
    _wait_for(athena, bad_id, "FAILED", _budget_s(ctx, 240.0, 60), 240.0)

    batch = athena.batch_get_query_execution(QueryExecutionIds=[good_id, bad_id])
    assert batch["UnprocessedQueryExecutionIds"] == [], (
        f"both ids are this workgroup's queries, yet some were unprocessed: "
        f"{batch['UnprocessedQueryExecutionIds']!r}"
    )
    by_id = {q["QueryExecutionId"]: q for q in batch["QueryExecutions"]}
    assert sorted(by_id) == sorted([good_id, bad_id]), (
        f"the batch returned {len(by_id)} execution(s), expected exactly the 2 requested"
    )

    good, bad = by_id[good_id], by_id[bad_id]
    assert good["Status"]["State"] == "SUCCEEDED", (
        f"the batch reports the control as {good['Status']['State']!r}, expected SUCCEEDED"
    )
    assert "AthenaError" not in good["Status"], (
        f"a succeeded query carries an AthenaError: {good['Status'].get('AthenaError')!r}"
    )
    assert bad["Status"]["State"] == "FAILED", (
        f"the batch reports the failed query as {bad['Status']['State']!r}, expected FAILED"
    )
    err = bad["Status"]["AthenaError"]
    assert (err["ErrorCategory"], err["Retryable"]) == (2, False), (
        f"a division by zero is a USER (2) error that a retry cannot fix; got "
        f"category={err['ErrorCategory']!r} retryable={err['Retryable']!r}"
    )
    reason = bad["Status"].get("StateChangeReason")
    assert isinstance(reason, str) and "division by zero" in reason.lower(), (
        f"the FAILED query's StateChangeReason does not name the division by zero: {reason!r}"
    )
    submitted = bad["Status"]["SubmissionDateTime"]
    completed = bad["Status"].get("CompletionDateTime")
    assert isinstance(completed, datetime) and completed >= submitted, (
        f"the FAILED query completed at {completed!r}, expected a time no earlier than its "
        f"submission at {submitted!r}"
    )
    for q, text in ((good, "SELECT 6 * 7 AS answer"), (bad, "SELECT 6 / (7 - 7) AS answer")):
        assert (q["Query"], q["WorkGroup"]) == (text, workgroup), (
            f"the batch entry names query {q['Query']!r} in workgroup "
            f"{q['WorkGroup']!r}, expected {text!r} in the check's workgroup"
        )

    single = athena.get_query_execution(QueryExecutionId=bad_id)["QueryExecution"]["Status"]
    assert (single["State"], single["AthenaError"]) == ("FAILED", err), (
        f"GetQueryExecution reports {single['State']!r} with {single.get('AthenaError')!r}, "
        f"while the batch reported FAILED with {err!r}"
    )

    # The result object is read where the workgroup sends it: only the succeeded query wrote one.
    good_key = f"runs/{good_id}.csv"
    bad_key = f"runs/{bad_id}.csv"
    assert good["ResultConfiguration"]["OutputLocation"] == f"s3://{bucket}/{good_key}", (
        f"the control's OutputLocation is {good['ResultConfiguration']['OutputLocation']!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=good_key)["Body"].read().decode()
    assert body == '"answer"\n"42"\n', f"the control's result object holds {body!r}"
    missing = _head_status(s3, bucket, bad_key)
    assert missing == "404", f"the failed query's result object answered {missing!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
