"""parallel-catch-listing-states-all-beside-another-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-catch-listing-states-all-beside-another-name-rejected"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_WORKER_ERROR = "Worker.Broken"
_WORKER_CAUSE = "label printer offline"
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
#: A deleted state machine is still described for a minute or two before it is removed.
_REMOVAL_WAIT_S = 300
#: GetActivityTask long-polls for up to a minute per call.
_TASK_WAIT_S = 150
_RUN_WAIT_S = 90


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _seconds(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, left - 10.0))


def _execution_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-all-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Description="sim2real activity-only workflow role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _await_removal(sfn, arns):
    """Wait until every deleted state machine stops being described, so the role outlives them."""
    deadline = time.monotonic() + _REMOVAL_WAIT_S
    pending = list(arns)
    delay = 2.0
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still described {_REMOVAL_WAIT_S} s after delete"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _machine(ctx, sfn, definition, role_arn, created):
    """CreateStateMachine, retried while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-all-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        created.append(arn)
        ctx.on_cleanup(_teardown_machine(sfn, arn))
        return arn
    raise AssertionError("unreachable")


def _teardown_machine(sfn, arn):
    return lambda: _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                         "StateMachineDoesNotExist")


def _halt(sfn, exec_arn):
    try:
        status = sfn.describe_execution(executionArn=exec_arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return
        raise
    if status == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn, error="Cleanup", cause="check finished")


def _start(ctx, sfn, machine_arn, payload):
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("sim2real-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    ctx.on_cleanup(lambda e=exec_arn: _halt(sfn, e))
    return exec_arn


def _claim(ctx, sfn, activity_arn):
    """Long-poll GetActivityTask until it hands out a task."""
    deadline = time.monotonic() + _seconds(ctx, _TASK_WAIT_S)
    while time.monotonic() < deadline:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no activity task was handed to the worker within {_TASK_WAIT_S} s")


def _settle(ctx, sfn, exec_arn):
    deadline = time.monotonic() + _seconds(ctx, _RUN_WAIT_S)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {_RUN_WAIT_S} s")
        time.sleep(1)


def _events(sfn, exec_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


def _refused_create(ctx, sfn, machines, **request):
    """(code, message) of a refused CreateStateMachine; an accepted one is deleted and fails."""
    try:
        arn = sfn.create_state_machine(**request)["stateMachineArn"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    machines.append(arn)
    ctx.on_cleanup(_teardown_machine(sfn, arn))
    raise AssertionError("the definition was expected to be refused, yet a machine was created")


def _definition(activity_arn, catchers):
    return {
        "StartAt": "Fanout",
        "States": {
            "Fanout": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Tally",
                     "States": {"Tally": {"Type": "Pass", "Result": 3, "End": True}}},
                    {"StartAt": "Label",
                     "States": {"Label": {"Type": "Task", "Resource": activity_arn,
                                          "TimeoutSeconds": 120, "End": True}}},
                ],
                "Catch": catchers,
                "Next": "Joined",
            },
            "Misrouted": {"Type": "Fail", "Error": "Misrouted", "Cause": "wrong catcher"},
            "Recovered": {"Type": "Pass", "End": True},
            "Joined": {"Type": "Pass", "End": True},
        },
    }


def _names(sfn):
    pages = sfn.get_paginator("list_state_machines").paginate()
    return {m["name"] for page in pages for m in page["stateMachines"]}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Parallel Catch listing States.ALL beside another error name is refused and nothing is
    created; with States.ALL alone in the last catcher the same Parallel is accepted and that
    catcher takes a branch's worker-reported error once an earlier, unmatched catcher passes it.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machines: list[str] = []
    ctx.on_cleanup(lambda: _await_removal(sfn, machines))
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-all-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(lambda: _gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                 "ActivityDoesNotExist"))

    legal = [
        {"ErrorEquals": ["Worker.Other"], "Next": "Misrouted"},
        {"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure", "Next": "Recovered"},
    ]
    # Created first, so the role is assumable before the refused definition is sent.
    accepted = _machine(ctx, sfn, _definition(activity_arn, legal), role_arn, machines)

    refused_name = ctx.unique_name("sim2real-sfn-all-")
    # The one change: the last catcher names States.ALL beside another error name.
    mixed = [legal[0], {**legal[1], "ErrorEquals": [_WORKER_ERROR, "States.ALL"]}]
    got = _refused_create(
        ctx, sfn, machines, name=refused_name,
        definition=json.dumps(_definition(activity_arn, mixed)), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    assert got == (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: States.ALL must appear "
        "alone and at end of list at /States/Fanout/Catch[1]/ErrorEquals[1]'",
    ), f"a catcher listing States.ALL beside {_WORKER_ERROR!r} gave {got!r}"
    assert refused_name not in _names(sfn), (
        f"the refused definition still left a state machine named {refused_name!r}"
    )

    run_input = {"parcel": "q-8"}
    exec_arn = _start(ctx, sfn, accepted, run_input)
    task = _claim(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=task["taskToken"], error=_WORKER_ERROR, cause=_WORKER_CAUSE)
    done = _settle(ctx, sfn, exec_arn)
    assert done["status"] == "SUCCEEDED", (
        f"the States.ALL catcher should have handled {_WORKER_ERROR!r}; the execution ended "
        f"{done['status']!r}: {done.get('error')!r} / {done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert out == {"parcel": "q-8",
                   "failure": {"Error": _WORKER_ERROR, "Cause": _WORKER_CAUSE}}, (
        f"the handler's input should carry the worker's own error name and cause: {out!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in _events(sfn, exec_arn)
               if "stateEnteredEventDetails" in e]
    assert "Recovered" in entered and "Misrouted" not in entered and "Joined" not in entered, (
        f"states entered were {entered!r}; only the States.ALL catcher matches this error"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
