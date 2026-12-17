"""activity-result-selector-missing-path-escapes-catch-naming-states-runtime."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-result-selector-missing-path-escapes-catch-naming-states-runtime"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# DeleteStateMachine returns at once; the machine reads DELETING for a minute or more.
_DELETE_WAIT_S = 600.0
_FINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_SELECTOR_PATH = "$.total"
_MISSING_OUTPUT = '{"count": 7}'
_DEFINITION = {
    "StartAt": "Tally",
    "States": {
        "Tally": {
            "Type": "Task",
            "Resource": "__ACTIVITY__",
            "TimeoutSeconds": 120,
            "ResultSelector": {"total.$": _SELECTOR_PATH},
            "ResultPath": "$.tally",
            "Catch": [
                {"ErrorEquals": ["States.Runtime"], "ResultPath": "$.runtime",
                 "Next": "RuntimeHandled"},
                {"ErrorEquals": ["Tally.Refused"], "ResultPath": "$.refused",
                 "Next": "RefusalHandled"},
            ],
            "Next": "Counted",
        },
        "RuntimeHandled": {"Type": "Pass", "End": True},
        "RefusalHandled": {"Type": "Pass", "End": True},
        "Counted": {"Type": "Pass", "End": True},
    },
}


def _unless_gone(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_s(ctx, want: float, reserve: float = 45.0) -> float:
    """``want`` seconds, cut to what is left of the running budget minus ``reserve``."""
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - reserve))


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rsel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone so its role outlives it."""
    started = time.monotonic()
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _wait_s(ctx, _DELETE_WAIT_S, reserve=5.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the state machine still read back {time.monotonic() - started:.0f} s after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-rsel-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_unless_gone(lambda: _remove_machine(ctx, sfn, arn),
                                "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _begin(ctx, sfn, machine: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_unless_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


def _take_task(ctx, sfn, activity: str, expect: dict) -> str:
    """Long-poll the activity for the task whose input is ``expect``; return its token."""
    deadline = time.monotonic() + _wait_s(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity, workerName="tally-worker")
        if task.get("taskToken"):
            got = json.loads(task["input"])
            assert got == expect, f"the worker was handed input {got!r}, expected {expect!r}"
            return task["taskToken"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no task reached the worker for input {expect!r}")


def _settle(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _FINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A ResultSelector path missing from a worker's completed result fails the execution with
    States.Runtime past a Catch naming it; the same Catch list takes a worker-reported error,
    recording Error and Cause at its ResultPath, and a result carrying the path completes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-inputpath-params.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-rsel-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_unless_gone(lambda: sfn.delete_activity(activityArn=activity),
                                "ActivityDoesNotExist"))
    definition = json.loads(json.dumps(_DEFINITION))
    definition["States"]["Tally"]["Resource"] = activity
    machine = _create_machine(ctx, sfn, definition, role_arn)

    # A result carrying the selected field is reshaped and merged.
    ok = _begin(ctx, sfn, machine, {"order": "a"})
    token = _take_task(ctx, sfn, activity, {"order": "a"})
    sfn.send_task_success(taskToken=token, output=json.dumps({"total": 7, "extra": True}))
    ok_desc = _settle(ctx, sfn, ok)
    assert ok_desc["status"] == "SUCCEEDED", (
        f"a result with the selected field should succeed, got {ok_desc['status']!r} "
        f"error={ok_desc.get('error')!r}")
    assert json.loads(ok_desc["output"]) == {"order": "a", "tally": {"total": 7}}, (
        f"ResultSelector output was {ok_desc['output']!r}")

    # A worker-reported error is taken by the catcher naming it.
    refused = _begin(ctx, sfn, machine, {"order": "b"})
    token = _take_task(ctx, sfn, activity, {"order": "b"})
    sfn.send_task_failure(taskToken=token, error="Tally.Refused", cause="ledger closed")
    refused_desc = _settle(ctx, sfn, refused)
    assert refused_desc["status"] == "SUCCEEDED", (
        f"the catcher naming Tally.Refused should take it, got {refused_desc['status']!r}")
    assert json.loads(refused_desc["output"]) == {
        "order": "b", "refused": {"Error": "Tally.Refused", "Cause": "ledger closed"}}, (
        f"the catcher's ResultPath held {refused_desc['output']!r}")
    assert "RefusalHandled" in _entered(_events(sfn, refused)), "RefusalHandled was not entered"

    # The worker completes, but its result lacks the selected field.
    broken = _begin(ctx, sfn, machine, {"order": "c"})
    token = _take_task(ctx, sfn, activity, {"order": "c"})
    sfn.send_task_success(taskToken=token, output=_MISSING_OUTPUT)
    broken_desc = _settle(ctx, sfn, broken)
    assert broken_desc["status"] == "FAILED", (
        f"a missing ResultSelector path should fail the execution past every catcher, got "
        f"{broken_desc['status']!r} output={broken_desc.get('output')!r}")
    assert broken_desc.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {broken_desc.get('error')!r}")
    cause = (
        "An error occurred while executing the state 'Tally' (entered at the event id #2). "
        f"The JSONPath '{_SELECTOR_PATH}' specified for the field 'total.$' could not be found "
        f"in the input '{_MISSING_OUTPUT}'"
    )
    assert broken_desc.get("cause") == cause, f"cause was {broken_desc.get('cause')!r}"

    events = _events(sfn, broken)
    kinds = [e["type"] for e in events]
    assert kinds.count("ActivityScheduled") == 1 and "ActivitySucceeded" in kinds, (
        f"the worker should have been handed one task and completed it; events {kinds!r}")
    entered = _entered(events)
    assert not {"RuntimeHandled", "RefusalHandled", "Counted"} & set(entered), (
        f"no state after Tally may run; entered {entered!r}")
    assert kinds[-1] == "ExecutionFailed", f"the last history event was {kinds[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
