"""list-calculation-executions-state-filter-reports-canceled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-state-filter-reports-canceled"
GROUP = "spark-calculations"
SERVICES = ["athena"]

_TERMINAL = {"COMPLETED", "FAILED", "CANCELED"}


def _left(ctx, cap_s):
    """Seconds a wait may take: cap_s, cut to what the check has left less a margin."""
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 10.0))


def _gone(undo, *missing):
    """Cleanup that runs undo() and accepts only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _clear_bucket(s3, bucket):
    """Delete every object Athena wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted from the results bucket")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _end_session(athena, session_id, budget_s):
    """Terminate the session and wait until Athena reports it TERMINATED."""
    athena.terminate_session(SessionId=session_id)
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in {"TERMINATED", "FAILED"}:
            return
        if time.monotonic() > deadline:
            raise RuntimeError(f"session still {state} after termination was requested")
        time.sleep(2)


def _calc_state(athena, calc_id, wanted, budget_s):
    """Poll a calculation until its state is in wanted; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_calculation_execution_status(CalculationExecutionId=calc_id)["Status"]["State"]
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"calculation stayed {state!r}, never reached any of {sorted(wanted)}")
        time.sleep(2)


def _listed(athena, session_id, state):
    """Ids ListCalculationExecutions returns for the session under StateFilter=state, every page."""
    ids, token = set(), None
    for _ in range(20):
        page = athena.list_calculation_executions(
            SessionId=session_id, StateFilter=state, **({"NextToken": token} if token else {}))
        ids.update(c["CalculationExecutionId"] for c in page["Calculations"])
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListCalculationExecutions kept returning a NextToken after 20 pages")


def _spark_session(ctx, athena, iam):
    """A results bucket, an execution role scoped to it, a Spark workgroup and an IDLE session."""
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bucket = ctx.unique_name("sim2real-spklist-")
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    workgroup = ctx.unique_name("sim2real-spklist-wg-")
    wg_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    role = ctx.unique_name("sim2real-spklist-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "athena.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    policy = "spark-results"
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": [
            "athena:GetWorkGroup", "athena:GetSessionStatus", "athena:TerminateSession",
            "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus",
            "athena:ListCalculationExecutions"], "Resource": wg_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(grants))

    athena.create_work_group(
        Name=workgroup,
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calc/"},
        },
        Tags=tag,
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    engine = {"CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1}
    ended = []
    # A session that cannot yet assume the new role ends before IDLE; IAM exposes no condition
    # to wait on, so the session start is retried a bounded number of times.
    time.sleep(10)  # fixed-wait: IAM propagation of the new execution role
    for attempt in range(4):
        session_id = athena.start_session(
            WorkGroup=workgroup, EngineConfiguration=engine, SessionIdleTimeoutInMinutes=15,
        )["SessionId"]
        ctx.on_cleanup(_gone(lambda sid=session_id: _end_session(athena, sid, 60), "ResourceNotFoundException"))
        deadline = time.monotonic() + _left(ctx, 180)
        while True:
            status = athena.get_session_status(SessionId=session_id)["Status"]
            if status["State"] == "IDLE":
                return bucket, session_id
            if status["State"] in {"FAILED", "TERMINATED", "DEGRADED"}:
                ended.append((status["State"], status.get("StateChangeReason")))
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"Spark session still {status['State']!r}, never IDLE")
            time.sleep(2)
        time.sleep(5 * (attempt + 1))
    raise AssertionError(f"no Spark session reached IDLE; each start ended as {ended!r}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Terminating a session mid-calculation makes ListCalculationExecutions report that calculation
    CANCELED, and StateFilter CANCELED and COMPLETED each return only the calculation in that state.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListCalculationExecutions.html
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    _bucket, session_id = _spark_session(ctx, athena, iam)

    done = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock="print(3 * 3)\n",
    )["CalculationExecutionId"]
    first = _calc_state(athena, done, _TERMINAL, _left(ctx, 120))
    assert first == "COMPLETED", f"the short calculation ended {first!r}, expected COMPLETED"

    slow = athena.start_calculation_execution(
        SessionId=session_id, CodeBlock="import time\ntime.sleep(240)\n",
    )["CalculationExecutionId"]
    # The sleep outlasts the termination by minutes, so the calculation cannot finish on its own.
    _end_session(athena, session_id, _left(ctx, 120))
    final = _calc_state(athena, slow, _TERMINAL, _left(ctx, 120))
    assert final == "CANCELED", f"the calculation unfinished at termination ended {final!r}, expected CANCELED"

    deadline = time.monotonic() + _left(ctx, 30)
    while True:
        rows = {c["CalculationExecutionId"]: c["Status"]["State"]
                for c in athena.list_calculation_executions(SessionId=session_id)["Calculations"]}
        if rows.get(slow) == "CANCELED" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (rows.get(slow), rows.get(done)) == ("CANCELED", "COMPLETED"), (
        f"unfiltered list states: interrupted={rows.get(slow)!r}, completed={rows.get(done)!r}")

    canceled = _listed(athena, session_id, "CANCELED")
    assert canceled == {slow}, (
        f"StateFilter=CANCELED listed {len(canceled)} calculation(s), interrupted={slow in canceled}, "
        f"completed={done in canceled}")
    completed = _listed(athena, session_id, "COMPLETED")
    assert completed == {done}, (
        f"StateFilter=COMPLETED listed {len(completed)} calculation(s), completed={done in completed}, "
        f"interrupted={slow in completed}")
    running = _listed(athena, session_id, "RUNNING")
    assert running == set(), f"StateFilter=RUNNING listed {len(running)} calculation(s) after the session ended"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
