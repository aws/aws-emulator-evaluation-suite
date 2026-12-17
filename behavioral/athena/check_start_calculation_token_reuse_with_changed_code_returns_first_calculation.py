"""start-calculation-token-reuse-with-changed-code-returns-first-calculation."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-calculation-token-reuse-with-changed-code-returns-first-calculation"
GROUP = "error-semantics"
SERVICES = ["athena"]

_DPUS = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
_ENDED = {"COMPLETED", "FAILED", "CANCELED"}
_NO_WORKGROUP = ("InvalidRequestException", "WorkGroup is not found.")


def _undo(fn, *gone_codes):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _until(ctx, read, done, want_s: float, what: str):
    """Re-read ``read()`` every 2 s until ``done(value)``; raise naming the last value."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2.0)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} result object(s) were not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_workgroup(athena, name: str) -> None:
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _NO_WORKGROUP:
            raise


def _workgroup_gone(athena, name: str) -> None:
    """Raise while the workgroup, and so a session that may use the role or bucket, remains."""
    try:
        athena.get_work_group(WorkGroup=name)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) == _NO_WORKGROUP:
            return
        raise
    raise AssertionError("the workgroup still exists, so its role and bucket are kept")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _spark_estate(ctx):
    """A results bucket, an execution role scoped to it and a PySpark workgroup, all torn down."""
    s3, iam, athena = ctx.client("s3"), ctx.client("iam"), ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-athtok-wg-")
    bucket = ctx.unique_name("sim2real-athtok-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo(lambda: (_workgroup_gone(athena, workgroup), _empty_bucket(s3, bucket)),
                          "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-athtok-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: (_workgroup_gone(athena, workgroup), _drop_role(iam, role)),
                          "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["athena:GetWorkGroup", "athena:GetSessionStatus",
                                       "athena:GetCalculationExecution"],
         "Resource": f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="results-access", PolicyDocument=json.dumps(access))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/spark/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_workgroup(athena, workgroup))
    return athena, s3, workgroup


def _close_session(ctx, athena, session_id: str) -> None:
    """Let every calculation end, terminate the session and wait until it has ended."""
    _until(ctx, lambda: [c["Status"]["State"] for c in athena.list_calculation_executions(
        SessionId=session_id, MaxResults=100)["Calculations"]],
        lambda states: all(s in _ENDED for s in states), 120.0, "the session's calculations")
    for attempt in range(6):
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in ("TERMINATED", "FAILED"):
            return
        try:
            athena.terminate_session(SessionId=session_id)
            break
        except ClientError as exc:
            # A terminate racing the session's own update is refused; it is sent again once idle.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 5:
                raise
            time.sleep(2.0 * (attempt + 1))
    _until(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
           lambda s: s in ("TERMINATED", "FAILED"), 120.0, "session termination")


def _idle_session(ctx, athena, workgroup: str) -> str:
    for attempt in range(8):
        try:
            session_id = athena.start_session(
                WorkGroup=workgroup, EngineConfiguration=_DPUS, SessionIdleTimeoutInMinutes=15,
            )["SessionId"]
            break
        except ClientError as exc:
            # A role created moments ago is refused until IAM has propagated it.
            message = exc.response["Error"].get("Message", "")
            if not message.startswith("Misconfigured service role") or attempt == 7:
                raise
            time.sleep(min(3.0 * 1.5 ** attempt, 20.0))
    ctx.on_cleanup(lambda: _close_session(ctx, athena, session_id))
    state = _until(ctx, lambda: athena.get_session_status(SessionId=session_id)["Status"]["State"],
                   lambda s: s in ("IDLE", "FAILED", "DEGRADED", "TERMINATED"), 200.0, "session start")
    assert state == "IDLE", f"the session ended at {state!r} instead of becoming IDLE"
    return session_id


def _session_calculations(athena, session_id: str) -> list:
    ids, token = [], {}
    for _ in range(20):
        page = athena.list_calculation_executions(SessionId=session_id, **token)
        ids.extend(c["CalculationExecutionId"] for c in page["Calculations"])
        if not page.get("NextToken"):
            break
        token = {"NextToken": page["NextToken"]}
    return ids


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartCalculationExecution sent again with the same ClientRequestToken returns the first
    calculation, even with different code, so the session runs only the first code once.
    """
    athena, _, workgroup = _spark_estate(ctx)
    session_id = _idle_session(ctx, athena, workgroup)
    token = uuid.uuid4().hex
    code = "print(sum(range(10)))"

    first = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock=code, ClientRequestToken=token)["CalculationExecutionId"]
    assert isinstance(first, str) and 1 <= len(first) <= 36, (
        f"the calculation id {first!r} is outside the documented 1-36 characters")
    state = _until(
        ctx, lambda: athena.get_calculation_execution_status(CalculationExecutionId=first)[
            "Status"]["State"], lambda s: s in _ENDED, 150.0, "the first calculation")
    assert state == "COMPLETED", f"the first calculation ended {state!r}, not COMPLETED"

    again = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock=code, ClientRequestToken=token)["CalculationExecutionId"]
    assert again == first, (
        f"the repeated request returned a calculation id of {len(again)} characters that is not "
        "the first one")

    changed = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock="print(sum(range(20)))", ClientRequestToken=token)
    assert (changed["CalculationExecutionId"] == first, changed["State"]) == (True, "COMPLETED"), (
        f"the token sent with other code answered state {changed['State']!r} and "
        f"{'the first' if changed['CalculationExecutionId'] == first else 'another'} calculation id; "
        "expected the first, COMPLETED calculation")

    listed = _session_calculations(athena, session_id)
    assert listed == [first], (
        f"the session lists {len(listed)} calculation(s); only the first one was expected")
    kept = athena.get_calculation_execution_code(CalculationExecutionId=first)["CodeBlock"]
    assert kept == code, f"the token's calculation now holds {kept!r}, expected {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
