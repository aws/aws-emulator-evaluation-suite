"""parallel-retrier-exhausted-by-branch-task-failure-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-retrier-exhausted-by-branch-task-failure-fails-execution-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_ERROR = "Ledger.Locked"
_CAUSE = "ledger row held by another posting"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _quiet_if_absent(undo, *absent: str):
    """Cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _window(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 40.0))


def _workflow(activity_arn: str) -> dict:
    """A Parallel whose activity branch is retried once on States.TaskFailed, with no catcher."""
    return {
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Debit", "States": {"Debit": {
                        "Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 120,
                        "End": True}}},
                    {"StartAt": "Memo", "States": {"Memo": {
                        "Type": "Pass", "Result": "noted", "End": True}}},
                ],
                "ResultPath": "$.legs",
                "Retry": [{"ErrorEquals": ["States.TaskFailed"], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            },
        },
    }


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; done once it is unreadable, or DELETING with no execution running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine is {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, backing off while the new role cannot be assumed yet."""
    name = ctx.unique_name("sim2real-sfn-pex-")
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _poll_task(ctx, sfn, activity_arn: str) -> dict:
    stop = time.monotonic() + _window(ctx, 150.0)
    while time.monotonic() < stop:
        got = sfn.get_activity_task(activityArn=activity_arn, workerName="ledger-worker")
        if got.get("taskToken"):
            return got
    raise AssertionError("no activity task was handed out before the deadline")


def _run_once(ctx, sfn, machine: str, activity_arn: str, answers: list) -> tuple:
    """Start one execution, answer its branch tasks in order, and return (description, events)."""
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"entry": "e-88"}))["executionArn"]

    def _halt(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_quiet_if_absent(_halt, "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(machine.rsplit(':', 1)[1])}:.+",
        arn), f"execution ARN has an unexpected shape: {arn!r}"
    for answer in answers:
        token = _poll_task(ctx, sfn, activity_arn)["taskToken"]
        answer(token)
    stop = time.monotonic() + _window(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError("the execution was still RUNNING at the deadline")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once a Parallel's States.TaskFailed retrier is spent, a branch task failing again fails the
    execution with the worker's own error and cause, after exactly one rerun; a success passes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # GetActivityTask holds the connection for up to 60 s.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-pex-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    act_name = ctx.unique_name("sim2real-sfn-pex-")
    activity_arn = sfn.create_activity(
        name=act_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_quiet_if_absent(
        lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert activity_arn == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{act_name}", (
        f"activity ARN has an unexpected shape: {activity_arn!r}")

    machine = _create_machine(ctx, sfn, role_arn, _workflow(activity_arn))
    ctx.on_cleanup(lambda m=machine: _remove_machine(sfn, m, 60.0))
    assert re.fullmatch(
        rf"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:sim2real-sfn-pex-.+",
        machine), f"state machine ARN has an unexpected shape: {machine!r}"

    def succeed(token: str) -> None:
        sfn.send_task_success(taskToken=token, output=json.dumps({"posted": True}))

    def fail(token: str) -> None:
        sfn.send_task_failure(taskToken=token, error=_ERROR, cause=_CAUSE)

    # Control: the branch task succeeds at once, so the retrier is never used.
    ok, ok_events = _run_once(ctx, sfn, machine, activity_arn, [succeed])
    assert ok["status"] == "SUCCEEDED", (
        f"control execution ended {ok['status']!r} error={ok.get('error')!r}")
    assert json.loads(ok["output"]) == {"entry": "e-88", "legs": [{"posted": True}, "noted"]}, (
        f"control output was {ok['output']!r}")
    ok_kinds = [e["type"] for e in ok_events]
    assert ok_kinds.count("ActivityScheduled") == 1, f"control history was {ok_kinds!r}"

    # Both attempts fail: one rerun, then the error escapes the Parallel and ends the run.
    bad, bad_events = _run_once(ctx, sfn, machine, activity_arn, [fail, fail])
    assert (bad["status"], bad.get("error"), bad.get("cause")) == ("FAILED", _ERROR, _CAUSE), (
        f"execution ended {bad['status']!r} error={bad.get('error')!r} cause={bad.get('cause')!r}")
    assert "output" not in bad, f"the failed execution still produced output {bad['output']!r}"
    kinds = [e["type"] for e in bad_events]
    assert (kinds.count("ActivityScheduled"), kinds.count("ActivityFailed")) == (2, 2), (
        f"expected two scheduled and two failed attempts, history was {kinds!r}")
    memo = [e["stateEnteredEventDetails"]["name"] for e in bad_events
            if e["type"] == "PassStateEntered"]
    assert memo == ["Memo", "Memo"], f"the Pass branch was entered as {memo!r}"
    assert kinds[-1] == "ExecutionFailed" and "ParallelStateSucceeded" not in kinds, (
        f"history did not end in an execution failure: {kinds!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
