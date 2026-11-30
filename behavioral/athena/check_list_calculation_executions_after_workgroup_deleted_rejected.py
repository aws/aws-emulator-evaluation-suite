"""list-calculation-executions-after-workgroup-deleted-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-calculation-executions-after-workgroup-deleted-rejected"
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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_work_group(athena, workgroup: str) -> None:
    """Delete the workgroup, treating only Athena's not-found answer as already deleted."""
    try:
        athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) != ("InvalidRequestException", "WorkGroup is not found."):
            raise


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _execution_role(ctx, iam, bucket: str, workgroup: str) -> str:
    """A role Athena assumes for the workgroup's Spark sessions, scoped to its own bucket and group."""
    role = ctx.unique_name("sim2real-athspk-role-")
    wg_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "athena.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:ListBucket", "s3:DeleteObject", "s3:GetObject"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "athena:GetWorkGroup", "athena:GetSession", "athena:GetSessionStatus",
                    "athena:TerminateSession", "athena:StartCalculationExecution",
                    "athena:GetCalculationExecution", "athena:GetCalculationExecutionStatus",
                    "athena:GetCalculationExecutionCode", "athena:StopCalculationExecution",
                    "athena:ListCalculationExecutions", "athena:ListExecutors",
                ],
                "Resource": wg_arn,
            },
            {
                "Effect": "Allow",
                "Action": ["cloudwatch:PutMetricData"],
                "Resource": "*",
                "Condition": {"StringEquals": {"cloudwatch:namespace": "AmazonAthenaForApacheSpark"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="spark-session", PolicyDocument=json.dumps(policy))
    return arn


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _session_state(athena, session_id: str, want: set, budget_s: float, cap_s=None) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in want:
            return state
        if time.monotonic() > deadline:
            ended = state in ("TERMINATED", "FAILED", "DEGRADED")
            if cap_s is not None and budget_s < cap_s and not ended:
                raise TimeoutError(
                    f"session never reached {sorted(want)}; last seen {state!r}: the run budget "
                    "ended first; not graded"
                )
            raise AssertionError(f"session never reached {sorted(want)}; last seen {state!r}")
        time.sleep(2.0)


def _end_session(athena, session_id: str, ended: dict) -> None:
    """Terminate the session and wait until Athena reports it TERMINATED."""
    if ended.get(session_id):
        return
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
        _session_state(athena, session_id, {"TERMINATED", "FAILED"}, 240.0)
    ended[session_id] = True


def _start_session(ctx, athena, workgroup: str, role_arn: str) -> str:
    """StartSession, retrying only while the new role is not yet assumable by Athena."""
    for attempt in range(8):
        try:
            return athena.start_session(
                WorkGroup=workgroup,
                Description="sim2real calculation history",
                EngineConfiguration={
                    "CoordinatorDpuSize": 1, "MaxConcurrentDpus": 2, "DefaultExecutorDpuSize": 1,
                },
            )["SessionId"]
        except ClientError as exc:
            # A just-created role reads as unassumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(2.0 * (attempt + 1))
    raise AssertionError("StartSession was never accepted")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A terminated Spark session keeps its calculation history while its workgroup exists, and once
    the workgroup is deleted ListCalculationExecutions refuses that session id.

    Reference: https://docs.aws.amazon.com/athena/latest/APIReference/API_ListCalculationExecutions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-athspk-res-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-athspk-wg-")
    role_arn = _execution_role(ctx, iam, bucket, workgroup)
    athena.create_work_group(
        Name=workgroup,
        Description="sim2real calculation history",
        Configuration={
            "EngineVersion": {"SelectedEngineVersion": "PySpark engine version 3"},
            "ExecutionRole": role_arn,
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/calcs/"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_work_group(athena, workgroup))

    ended: dict = {}
    session_id = _start_session(ctx, athena, workgroup, role_arn)
    ctx.on_cleanup(lambda: _end_session(athena, session_id, ended))
    _session_state(athena, session_id, {"IDLE"}, _budget_s(ctx, 300.0, 120), 300.0)

    calc_id = athena.start_calculation_execution(SessionId=session_id, CodeBlock="print(6 * 7)")[
        "CalculationExecutionId"
    ]
    cap_s = 180.0
    timeout_s = _budget_s(ctx, cap_s, 120)
    deadline = time.monotonic() + timeout_s
    while True:
        calc_state = athena.get_calculation_execution_status(CalculationExecutionId=calc_id)[
            "Status"]["State"]
        if calc_state == "COMPLETED":
            break
        if time.monotonic() > deadline:
            if timeout_s < cap_s and calc_state not in ("FAILED", "CANCELING", "CANCELED"):
                raise TimeoutError(
                    f"the calculation never reached COMPLETED; last seen {calc_state!r}: the run "
                    "budget ended first; not graded"
                )
            raise AssertionError(f"the calculation never reached COMPLETED; last seen {calc_state!r}")
        time.sleep(2.0)

    _end_session(athena, session_id, ended)
    history = athena.list_calculation_executions(SessionId=session_id)["Calculations"]
    listed = [(c["CalculationExecutionId"] == calc_id, c["Status"]["State"]) for c in history]
    assert listed == [(True, "COMPLETED")], (
        f"a terminated session lists {listed!r}, expected only its one COMPLETED calculation"
    )

    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)
    gone = _refusal(lambda: athena.get_work_group(WorkGroup=workgroup))
    assert gone == ("InvalidRequestException", "WorkGroup is not found."), (
        f"GetWorkGroup on the deleted workgroup answered {gone!r}"
    )

    refused = _refusal(lambda: athena.list_calculation_executions(SessionId=session_id))
    expected = ("InvalidRequestException", "Not authorized to make this request.")
    assert refused == expected, (
        f"ListCalculationExecutions for a session of a deleted workgroup answered {refused!r}, "
        f"expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
