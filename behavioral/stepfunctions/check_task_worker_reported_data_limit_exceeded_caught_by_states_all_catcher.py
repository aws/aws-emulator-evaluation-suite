"""task-worker-reported-data-limit-exceeded-caught-by-states-all-catcher."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-worker-reported-data-limit-exceeded-caught-by-states-all-catcher"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TERMINAL_ERROR = "States.DataLimitExceeded"
_LABEL = "dle-catch"


def _not_found_ok(undo, *absent: str):
    """A cleanup that lets only the resource's own not-found codes through and raises the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(20.0, min(cap_s, left - 45.0)))


def _with_catchers(activity: str, catchers: list) -> dict:
    """One worker Task with ``catchers``, each routing to a Pass that records its route."""
    routes = {c["Next"] for c in catchers}
    states = {name: {"Type": "Pass", "Result": name, "ResultPath": "$.route", "End": True}
              for name in routes}
    states["Stack"] = {"Type": "Task", "Resource": activity, "TimeoutSeconds": 240,
                       "Catch": catchers, "End": True}
    return {"StartAt": "Stack", "States": states}


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution left on its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING",
                                      maxResults=1)["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine is {status!r} 30 s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sm-dle-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": _LABEL}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The role created just before may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_not_found_ok(lambda: _remove_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        f"CreateStateMachine returned an ARN of another shape: {arn!r}"
    )
    return arn


def _fail_one(ctx, sfn, machine: str, activity: str, error: str, cause: str) -> tuple:
    """Run one execution whose worker reports ``error``; its terminal description and history."""
    body = {"pallet": cause}
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_not_found_ok(stop, "ExecutionDoesNotExist"))
    deadline = _limit(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="stacker")
        if task.get("taskToken"):
            break
        if time.monotonic() > deadline:
            raise AssertionError("no activity task reached the worker while the execution ran")
    assert json.loads(task["input"]) == body, f"the worker was handed {task['input']!r}"
    sfn.send_task_failure(taskToken=task["taskToken"], error=error, cause=cause)
    deadline = _limit(ctx, 150.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for page in pages for e in page["events"]]


def _passes_entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if e["type"] == "PassStateEntered"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A States.DataLimitExceeded name that a worker reports is an ordinary task error: a lone
    States.ALL catcher takes it, and a catcher naming it ahead of States.ALL takes it first.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # GetActivityTask long-polls for up to 60 s, so the read timeout has to outlast it.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-dle-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_not_found_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    act_name = ctx.unique_name("sim2real-act-dle-")
    activity = sfn.create_activity(name=act_name,
                                   tags=[{"key": "sim2real", "value": _LABEL}])["activityArn"]
    ctx.on_cleanup(_not_found_ok(lambda: sfn.delete_activity(activityArn=activity),
                                 "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{act_name}", (
        f"CreateActivity returned an ARN of another shape: {activity!r}"
    )
    wildcard_only = _machine(ctx, sfn, role_arn, _with_catchers(activity, [
        {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "AnyError"}]))
    explicit = _machine(ctx, sfn, role_arn, _with_catchers(activity, [
        {"ErrorEquals": [_TERMINAL_ERROR], "ResultPath": "$.fault", "Next": "NamedLimit"},
        {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "AnyError"}]))

    desc, events = _fail_one(ctx, sfn, wildcard_only, activity, _TERMINAL_ERROR, "too-big-b")
    assert desc["status"] == "SUCCEEDED", (
        f"a reported {_TERMINAL_ERROR} under a lone States.ALL catcher ended "
        f"{desc['status']!r} with {desc.get('error')!r}; the catcher should have taken it"
    )
    want = {"pallet": "too-big-b", "fault": {"Error": _TERMINAL_ERROR, "Cause": "too-big-b"},
            "route": "AnyError"}
    assert json.loads(desc["output"]) == want, f"the States.ALL output is {desc['output']!r}"
    assert _passes_entered(events) == ["AnyError"], (
        f"the States.ALL execution entered {_passes_entered(events)!r}"
    )

    desc, events = _fail_one(ctx, sfn, explicit, activity, _TERMINAL_ERROR, "too-big-c")
    assert desc["status"] == "SUCCEEDED", (
        f"a catcher naming {_TERMINAL_ERROR} left it uncaught: {desc['status']!r} "
        f"{desc.get('error')!r}"
    )
    want = {"pallet": "too-big-c", "fault": {"Error": _TERMINAL_ERROR, "Cause": "too-big-c"},
            "route": "NamedLimit"}
    assert json.loads(desc["output"]) == want, f"the named catcher's output is {desc['output']!r}"
    assert _passes_entered(events) == ["NamedLimit"], (
        f"the named catcher's execution entered {_passes_entered(events)!r}, expected the "
        f"catcher listed ahead of States.ALL"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
