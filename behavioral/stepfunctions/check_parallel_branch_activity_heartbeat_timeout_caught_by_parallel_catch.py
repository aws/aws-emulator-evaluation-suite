"""parallel-branch-activity-heartbeat-timeout-caught-by-parallel-catch."""
from __future__ import annotations

import json
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-activity-heartbeat-timeout-caught-by-parallel-catch"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_HEARTBEAT_S = 2
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 30.0)


def _flow(activity_arn: str) -> str:
    branch = {
        "StartAt": "AwaitWorker",
        "States": {
            "AwaitWorker": {
                "Type": "Task",
                "Resource": activity_arn,
                "HeartbeatSeconds": _HEARTBEAT_S,
                "TimeoutSeconds": 240,
                "End": True,
            }
        },
    }
    return json.dumps({
        "StartAt": "FanOut",
        "States": {
            "FanOut": {
                "Type": "Parallel",
                "Branches": [branch],
                "ResultPath": "$.branches",
                "Catch": [{
                    "ErrorEquals": ["States.HeartbeatTimeout"],
                    "ResultPath": "$.fault",
                    "Next": "Recovered",
                }],
                "Next": "Completed",
            },
            "Recovered": {
                "Type": "Pass",
                "Parameters": {"route": "recovered", "error.$": "$.fault.Error",
                               "ticket.$": "$.ticket"},
                "End": True,
            },
            "Completed": {
                "Type": "Pass",
                "Parameters": {"route": "completed", "branch.$": "$.branches[0]",
                               "ticket.$": "$.ticket"},
                "End": True,
            },
        },
    })


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and wait until it is gone, or deleting with no execution
    left running, so nothing still assumes its role once the role is deleted."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _create_machine(ctx, sfn, role_arn: str, definition: str) -> str:
    """Create the machine, retrying while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-sfn-hbpar-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # poll-interval: IAM trust propagation backoff
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a, max(20.0, (ctx.time_left() or 60.0) - 5.0)))
        return arn
    raise AssertionError("unreachable")


def _claim(poller, activity_arn: str, ticket: str, budget_s: float) -> str:
    """Long-poll the activity until the task carrying ``ticket`` is handed out; return its token."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = poller.get_activity_task(activityArn=activity_arn, workerName="branch-worker")
        token = got.get("taskToken")
        if token:
            seen = json.loads(got["input"]).get("ticket")
            assert seen == ticket, f"worker was handed ticket {seen!r}, expected {ticket!r}"
            return token
    raise AssertionError(f"no activity task for ticket {ticket!r} within {budget_s:.0f}s")


def _settle(sfn, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(1.0)


def _start(ctx, sfn, sm_arn: str, ticket: str) -> str:
    arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"ticket": ticket}))[
        "executionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
    return arn


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An activity Task in a Parallel branch that misses its heartbeat fails the branch, and the
    Parallel's own States.HeartbeatTimeout catcher routes on; a worker that answers completes it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))

    role_name = ctx.unique_name("sim2real-sfn-hbpar-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-hbpar-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    sm_arn = _create_machine(ctx, sfn, role_arn, _flow(activity_arn))

    # Legal neighbour: the worker answers, so the branch completes and no catcher runs.
    answered = f"answered-{uuid.uuid4().hex[:10]}"
    ok_arn = _start(ctx, sfn, sm_arn, answered)
    token = _claim(poller, activity_arn, answered, _wait_budget(ctx))
    sfn.send_task_success(taskToken=token, output=json.dumps({"echo": answered}))
    ok = _settle(sfn, ok_arn, _wait_budget(ctx))
    assert ok["status"] == "SUCCEEDED", (
        f"answered branch ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}")
    ok_out = json.loads(ok["output"])
    assert ok_out == {"route": "completed", "branch": {"echo": answered}, "ticket": answered}, (
        f"answered branch output was {ok_out!r}")

    # The subject: the worker claims the task and never heartbeats.
    silent = f"silent-{uuid.uuid4().hex[:10]}"
    hb_arn = _start(ctx, sfn, sm_arn, silent)
    _claim(poller, activity_arn, silent, _wait_budget(ctx))
    hb = _settle(sfn, hb_arn, _wait_budget(ctx))
    assert hb["status"] == "SUCCEEDED", (
        "a Parallel whose Catch names States.HeartbeatTimeout must recover the branch's "
        f"heartbeat timeout; got {hb['status']!r}: {hb.get('error')!r}")
    hb_out = json.loads(hb["output"])
    assert hb_out == {"route": "recovered", "error": "States.Timeout", "ticket": silent}, (
        f"caught heartbeat timeout produced {hb_out!r}")

    history = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=hb_arn):
        history.extend(page["events"])
    kinds = [e["type"] for e in history]
    assert "ActivityTimedOut" in kinds, f"history of the silent run lacks ActivityTimedOut: {kinds!r}"
    assert "ParallelStateFailed" in kinds, f"history of the silent run lacks ParallelStateFailed: {kinds!r}"
    assert "ActivitySucceeded" not in kinds, f"silent run recorded an ActivitySucceeded: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
