"""map-catch-on-states-timeout-routes-a-timed-out-iteration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-on-states-timeout-routes-a-timed-out-iteration"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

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
    name = ctx.unique_name("sim2real-sfn-map-")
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
    name = ctx.unique_name("sim2real-sfn-map-")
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


def _definition(activity_arn, catch_on):
    return {
        "StartAt": "PerItem",
        "States": {
            "PerItem": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Pack",
                    "States": {"Pack": {"Type": "Task", "Resource": activity_arn,
                                        "TimeoutSeconds": 5, "End": True}},
                },
                "Catch": [{"ErrorEquals": [catch_on], "ResultPath": "$.failure",
                           "Next": "Recovered"}],
                "Next": "Packed",
            },
            "Recovered": {"Type": "Pass", "End": True},
            "Packed": {"Type": "Pass", "End": True},
        },
    }


def _entered(sfn, exec_arn):
    return [e["stateEnteredEventDetails"]["name"] for e in _events(sfn, exec_arn)
            if "stateEnteredEventDetails" in e]


# timing:real-time — workflow: 5 s https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A Task timing out in an inline Map iteration fails the Map with States.Timeout, which the
    Map's own Catch naming States.Timeout routes to its handler with the error at ResultPath;
    a Catch naming States.TaskFailed does not match it, so the execution fails States.Timeout.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)
    machines: list[str] = []
    ctx.on_cleanup(lambda: _await_removal(sfn, machines))
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-map-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(lambda: _gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                 "ActivityDoesNotExist"))

    catching = _machine(ctx, sfn, _definition(activity_arn, "States.Timeout"), role_arn, machines)
    order = {"order": "m-9", "items": [{"sku": "m-1"}]}
    exec_arn = _start(ctx, sfn, catching, order)
    claimed = _claim(ctx, sfn, activity_arn)
    assert json.loads(claimed["input"]) == {"sku": "m-1"}, (
        f"the iteration's task got input {claimed['input']!r}, expected the item {{'sku': 'm-1'}}"
    )
    # The claimed task is never answered, so its 5 s TimeoutSeconds runs out.
    done = _settle(ctx, sfn, exec_arn)
    assert done["status"] == "SUCCEEDED", (
        f"the Map's Catch should have handled the iteration timeout; the execution ended "
        f"{done['status']!r}: {done.get('error')!r} / {done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert set(out) == {"order", "items", "failure"} and out["items"] == order["items"], (
        f"the handler's input should be the Map's input plus the error at $.failure: {out!r}"
    )
    assert out["failure"].get("Error") == "States.Timeout", (
        f"the caught error object was {out['failure']!r}, expected Error 'States.Timeout'"
    )
    names = _entered(sfn, exec_arn)
    assert "Recovered" in names and "Packed" not in names, (
        f"states entered were {names!r}; the Catch must route to Recovered and skip Packed"
    )

    # The neighbour: States.TaskFailed in the same Catch does not match a timeout.
    missing = _machine(
        ctx, sfn, _definition(activity_arn, "States.TaskFailed"), role_arn, machines
    )
    other_arn = _start(ctx, sfn, missing, {"order": "m-10", "items": [{"sku": "m-2"}]})
    _claim(ctx, sfn, activity_arn)
    ended = _settle(ctx, sfn, other_arn)
    assert (ended["status"], ended.get("error")) == ("FAILED", "States.Timeout"), (
        f"with only a States.TaskFailed catcher the iteration timeout must fail the execution; "
        f"got {ended['status']!r} / {ended.get('error')!r}"
    )
    other_names = _entered(sfn, other_arn)
    assert "Recovered" not in other_names, (
        f"a States.TaskFailed catcher routed a timeout to its handler: {other_names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
