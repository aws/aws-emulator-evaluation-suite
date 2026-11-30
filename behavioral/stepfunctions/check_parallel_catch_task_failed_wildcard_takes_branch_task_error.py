"""parallel-catch-task-failed-wildcard-takes-branch-task-error."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catch-task-failed-wildcard-takes-branch-task-error"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _undo(fn, *absent: str):
    """A cleanup calling ``fn``; any error other than the ``absent`` codes propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _await_removal(sfn, arn: str, budget_s: float) -> None:
    """Bounded read of the machine until it is not found or DELETING."""
    limit = time.monotonic() + budget_s
    while True:
        try:
            st = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if st == "DELETING":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"state machine still {st!r} after {budget_s}s")
        time.sleep(2)


def _setup(ctx, sfn) -> tuple:
    """The role Step Functions assumes and the activity the first branch calls."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-par-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_POLICY),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    act = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-par-"),
                              tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_undo(lambda: sfn.delete_activity(activityArn=act), "ActivityDoesNotExist"))
    return role_arn, act


def _machine(ctx, sfn, role_arn: str, act: str, timeout_s: int) -> str:
    """The Parallel machine whose first branch is the activity Task timing out after
    ``timeout_s`` seconds, with one Catch naming States.TaskFailed."""
    definition = {
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Call", "States": {
                        "Call": {"Type": "Task", "Resource": act, "TimeoutSeconds": timeout_s,
                                 "End": True}}},
                    {"StartAt": "Fixed", "States": {
                        "Fixed": {"Type": "Pass", "Result": "fixed", "End": True}}},
                ],
                "ResultPath": "$.branches",
                "Catch": [{"ErrorEquals": ["States.TaskFailed"], "ResultPath": "$.caught",
                           "Next": "Recovered"}],
                "End": True,
            },
            "Recovered": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-par-")
    for i in range(8):
        try:
            sm = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago is refused until it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or i == 7:
                raise
            time.sleep(min(2 ** i, 15))
    ctx.on_cleanup(lambda: _await_removal(sfn, sm, max(10.0, min(60.0, _time_left(ctx)))))
    ctx.on_cleanup(_undo(lambda: sfn.delete_state_machine(stateMachineArn=sm),
                         "StateMachineDoesNotExist"))
    return sm


def _execute(ctx, sfn, sm: str, act: str, answer) -> tuple:
    """One execution whose activity task gets ``answer(token)``; returns (describe, history)."""
    ex = sfn.start_execution(stateMachineArn=sm, name=ctx.unique_name("par-"),
                             input=json.dumps({"order": "o-12"}))["executionArn"]
    ctx.on_cleanup(_undo(lambda e=ex: sfn.stop_execution(executionArn=e), "ExecutionDoesNotExist"))
    task = sfn.get_activity_task(activityArn=act, workerName="par-worker")
    assert task.get("taskToken"), f"the branch Task handed out no activity task: {task!r}"
    answer(task["taskToken"])
    limit = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30))
    while True:
        desc = sfn.describe_execution(executionArn=ex)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > limit:
            raise AssertionError("execution still RUNNING after the activity was answered")
        time.sleep(1)
    history = [ev for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex)
               for ev in page["events"]]
    return desc, history


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task failing inside a Parallel branch fails the Parallel, and a Catch naming the
    States.TaskFailed wildcard takes it, recording the branch's own error name and cause; a
    branch Task timing out raises States.Timeout, which that wildcard does not catch.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn, act = _setup(ctx, sfn)
    sm = _machine(ctx, sfn, role_arn, act, 180)

    ok, ok_hist = _execute(ctx, sfn, sm, act, lambda tok: sfn.send_task_success(
        taskToken=tok, output=json.dumps({"charged": 30})))
    assert ok["status"] == "SUCCEEDED", f"control execution ended {ok['status']!r}"
    ok_out = json.loads(ok["output"])
    assert ok_out == {"order": "o-12", "branches": [{"charged": 30}, "fixed"]}, (
        f"control output was {ok_out!r}, expected both branch results in branch order"
    )

    bad, bad_hist = _execute(ctx, sfn, sm, act, lambda tok: sfn.send_task_failure(
        taskToken=tok, error="Payment.Declined", cause="card expired"))
    assert bad["status"] == "SUCCEEDED", (
        f"execution with a failing branch Task ended {bad['status']!r} ({bad.get('error')!r}), "
        f"expected the Parallel's States.TaskFailed catcher to recover it"
    )
    bad_out = json.loads(bad["output"])
    assert bad_out == {"order": "o-12",
                       "caught": {"Error": "Payment.Declined", "Cause": "card expired"}}, (
        f"recovered output was {bad_out!r}, expected the input plus the branch error at $.caught"
    )
    kinds = [ev["type"] for ev in bad_hist]
    assert "ParallelStateFailed" in kinds and "ParallelStateSucceeded" not in kinds, (
        f"history {kinds!r} should show the Parallel failing before the catcher ran"
    )
    entered = [ev["stateEnteredEventDetails"]["name"] for ev in bad_hist
               if ev["type"].endswith("StateEntered")]
    assert entered[-1] == "Recovered", f"last state entered was {entered[-1]!r}, not Recovered"

    # The worker takes this machine's activity task and never answers, so the branch Task
    # times out.
    quick = _machine(ctx, sfn, role_arn, act, 3)
    ex = sfn.start_execution(stateMachineArn=quick, name=ctx.unique_name("par-"),
                             input=json.dumps({"order": "o-12"}))["executionArn"]
    ctx.on_cleanup(_undo(lambda: sfn.stop_execution(executionArn=ex), "ExecutionDoesNotExist"))
    taken = sfn.get_activity_task(activityArn=act, workerName="par-worker")
    assert taken.get("taskToken"), f"the branch Task handed out no activity task: {taken!r}"
    limit = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 30))
    while True:
        late = sfn.describe_execution(executionArn=ex)
        if late["status"] != "RUNNING":
            break
        if time.monotonic() > limit:
            raise AssertionError("execution with a timing-out branch Task still RUNNING")
        time.sleep(1)
    got = (late["status"], late.get("error"))
    assert got == ("FAILED", "States.Timeout"), (
        f"execution whose branch Task timed out ended {got!r}, expected States.TaskFailed not "
        f"to catch States.Timeout"
    )
    late_entered = [ev["stateEnteredEventDetails"]["name"]
                    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex)
                    for ev in page["events"] if ev["type"].endswith("StateEntered")]
    assert "Recovered" not in late_entered, (
        f"states entered were {late_entered!r}, expected the timed-out Parallel not to recover"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
