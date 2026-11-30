"""list-calculation-executions-pages-newest-first-and-rejects-page-size-over-limit."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-pages-newest-first-and-rejects-page-size-over-limit"
GROUP = "pagination"
SERVICES = ["athena"]

_TAG = "list-calculation-executions-paging"
_CALCULATIONS = 3
# MaxResults is modelled 1..100.
_PAGE_LIMIT = 100
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, wanted_s, reserve_s=60.0):
    """(deadline, cut): ``wanted_s`` cut by a cleanup reserve, at least half the time left."""
    left = ctx.time_left()
    budget = wanted_s if left is None else max(1.0, min(wanted_s, max(left - reserve_s, left / 2)))
    return time.monotonic() + budget, budget < wanted_s


def _purge_bucket(s3, bucket):
    """Remove every object the session wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"DeleteObjects could not remove {len(errors)} object(s)")
    s3.delete_bucket(Bucket=bucket)


def _results_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-athena-paging-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    return bucket


def _execution_role(ctx, iam, bucket):
    """A role Athena's Spark engine assumes, limited to the results bucket and its own logs."""
    name = ctx.unique_name("sim2real-athena-paging-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole must return an IAM role ARN in this account with an empty region field, "
        f"got one of length {len(arn)}")
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "AmazonAthenaForApacheSpark"}}},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="spark-results", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="spark-results"), "NoSuchEntity"))
    return arn


def _session_state(athena, session_id):
    return athena.get_session_status(SessionId=session_id)["Status"]["State"]


def _end_session(athena, session_id, wait_s):
    """Terminate the session and wait until it is TERMINATED, so its role and bucket stay usable."""
    if _session_state(athena, session_id) not in ("TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    deadline = time.monotonic() + wait_s
    while True:
        state = _session_state(athena, session_id)
        if state in ("TERMINATED", "FAILED"):
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"session still {state!r} {wait_s:.0f} s after TerminateSession")
        time.sleep(2)


def _open_session(ctx, athena, workgroup):
    """StartSession, retried while the new execution role propagates, then wait until IDLE."""
    deadline, _ = _deadline(ctx, 180)
    attempts = 0
    while True:
        attempts += 1
        try:
            session_id = athena.start_session(
                WorkGroup=workgroup,
                Description="sim2real calculation paging",
                EngineConfiguration={"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2,
                                     "DefaultExecutorDpuSize": 1},
                SessionIdleTimeoutInMinutes=5,
            )["SessionId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM propagation of the role created moments ago shows up as a request refusal.
            if err["Code"] != "InvalidRequestException" or attempts >= 10 \
                    or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempts, 20))
    ctx.on_cleanup(lambda sid=session_id: _end_session(athena, sid, 40))
    assert _UUID.fullmatch(session_id), (
        f"StartSession must return a UUID SessionId, got one of length {len(session_id)}")
    deadline, cut = _deadline(ctx, 420)
    while True:
        state = _session_state(athena, session_id)
        if state == "IDLE":
            return session_id
        assert state not in ("FAILED", "TERMINATED", "DEGRADED"), (
            f"the session must become IDLE, it settled at {state!r}: "
            f"{athena.get_session_status(SessionId=session_id)['Status']!r}")
        if time.monotonic() >= deadline:
            if cut:
                raise TimeoutError(
                    f"the session still {state!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"the session was still {state!r} at its deadline")
        time.sleep(2)


def _run_calculation(ctx, athena, session_id, index):
    """Submit one calculation and wait until it is COMPLETED; returns its id."""
    calc_id = athena.start_calculation_execution(
        SessionId=session_id,
        Description=f"paging calculation {index}",
        CodeBlock=f"print({index} * 7)",
    )["CalculationExecutionId"]
    assert _UUID.fullmatch(calc_id), (
        f"calculation {index} must get a UUID CalculationExecutionId, got one of length "
        f"{len(calc_id)}")
    deadline, cut = _deadline(ctx, 240)
    while True:
        status = athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]
        if status["State"] == "COMPLETED":
            return calc_id
        assert status["State"] not in ("FAILED", "CANCELED"), (
            f"calculation {index} must complete, it reached {status!r}")
        if time.monotonic() >= deadline:
            if cut:
                raise TimeoutError(
                    f"calculation {index} still {status['State']!r}: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"calculation {index} still {status['State']!r}")
        time.sleep(2)


def _walk(athena, session_id, page_size):
    """Follow NextToken from the first page until a page carries none; returns the pages."""
    pages = []
    token = None
    while True:
        params = {"SessionId": session_id, "MaxResults": page_size}
        if token is not None:
            params["NextToken"] = token
        resp = athena.list_calculation_executions(**params)
        pages.append([c["CalculationExecutionId"] for c in resp["Calculations"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) <= _CALCULATIONS + 1, (
            f"paging {_CALCULATIONS} calculations at {page_size} per page did not end: {pages!r}")


def _refusal(call):
    """(code, message) of a call that must be refused; an accepted call fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"a page size over the limit must be refused, the call returned "
        f"{len(resp.get('Calculations', []))} calculation(s)")


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "cap:c2", "cap:c3")
def run(ctx) -> None:
    """ListCalculationExecutions pages a session's calculations newest first through the tokens it
    issues, with none repeated or lost, and refuses a page size one over its limit of 100.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListCalculationExecutions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _results_bucket(ctx, s3)
    role_arn = _execution_role(ctx, iam, bucket)
    workgroup = ctx.unique_name("sim2real-athena-paging-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calculations/"},
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
        },
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    session_id = _open_session(ctx, athena, workgroup)
    submitted = [_run_calculation(ctx, athena, session_id, i) for i in range(_CALCULATIONS)]
    newest_first = list(reversed(submitted))

    whole = athena.list_calculation_executions(SessionId=session_id, MaxResults=_PAGE_LIMIT)
    whole_ids = [c["CalculationExecutionId"] for c in whole["Calculations"]]
    assert whole_ids == newest_first, (
        f"one page of {_PAGE_LIMIT} must hold the session's {_CALCULATIONS} calculations newest first, "
        f"got {len(whole_ids)} id(s) in positions "
        f"{[submitted.index(i) if i in submitted else None for i in whole_ids]!r}")
    assert not whole.get("NextToken"), "a page holding every calculation must carry no NextToken"

    for page_size in (1, 2):
        pages = _walk(athena, session_id, page_size)
        assert all(len(p) <= page_size for p in pages), (
            f"no page may exceed MaxResults={page_size}: page sizes {[len(p) for p in pages]!r}")
        joined = [i for p in pages for i in p]
        assert joined == newest_first, (
            f"pages of {page_size} must join to every calculation once, newest first; got "
            f"positions {[submitted.index(i) if i in submitted else None for i in joined]!r} "
            f"over {len(pages)} page(s)")

    got = _refusal(lambda: athena.list_calculation_executions(
        SessionId=session_id, MaxResults=_PAGE_LIMIT + 1))
    assert got == ("InvalidRequestException", (
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_PAGE_LIMIT}")), (
        f"MaxResults={_PAGE_LIMIT + 1} must be refused with its own code and message, got {got!r}")

    # The legal neighbour at the limit still answers with every calculation.
    again = athena.list_calculation_executions(SessionId=session_id, MaxResults=_PAGE_LIMIT)
    again_ids = [c["CalculationExecutionId"] for c in again["Calculations"]]
    assert again_ids == newest_first, (
        f"MaxResults={_PAGE_LIMIT} after the refusal must still list every calculation newest "
        f"first, got positions "
        f"{[submitted.index(i) if i in submitted else None for i in again_ids]!r}")

    # Ended here, inside the check's own budget, so the bucket and role outlive the session.
    left = ctx.time_left()
    _end_session(athena, session_id, 240 if left is None else max(1.0, min(240, left - 30)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
