"""stop-execution-inside-inline-map-ends-history-at-execution-aborted."""
from __future__ import annotations

import json
import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-execution-inside-inline-map-ends-history-at-execution-aborted"
GROUP = "execution-lifecycle"
SERVICES = ["stepfunctions"]

_DEFINITION = {
    "StartAt": "EachItem",
    "States": {
        "EachItem": {
            "Type": "Map",
            "ItemsPath": "$.items",
            "End": True,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Linger",
                "States": {"Linger": {"Type": "Wait", "SecondsPath": "$.pause", "End": True}},
            },
        }
    },
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine_and_wait(ctx, sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone, so its role outlives the deletion; a
    machine whose stopped Map run is still settling can stay DELETING for minutes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    left = ctx.time_left()
    budget = 600.0 if left is None else max(120.0, min(600.0, left - 15.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the state machine was still present {budget:.0f}s after its delete")
        time.sleep(2)


def _state_machine(ctx, sfn, iam) -> str:
    """A STANDARD machine mapping each item onto a Wait, under its own permissionless role."""
    role = ctx.unique_name("sim2real-sfn-map-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-map-stop-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until states.amazonaws.com can assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(ctx, sfn, a))
    expected = (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                rf":stateMachine:{re.escape(name)}")
    assert re.fullmatch(expected, arn), f"CreateStateMachine returned stateMachineArn {arn!r}"
    return arn


def _launch(ctx, sfn, sm_arn: str, pause: int) -> str:
    items = [{"pause": pause, "n": 1}, {"pause": pause, "n": 2}]
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn,
                                   input=json.dumps({"items": items}))["executionArn"]
    ctx.on_cleanup(lambda: _halt_if_running(sfn, exec_arn))
    prefix = sm_arn.replace(":stateMachine:", ":execution:", 1)
    assert re.fullmatch(rf"{re.escape(prefix)}:[^:]+", exec_arn), (
        f"StartExecution returned executionArn {exec_arn!r}"
    )
    return exec_arn


def _halt_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _event_types(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


def _wait_for(ctx, read, ready, what: str):
    """``read()`` until ``ready(value)``, reading first and every 2 s, within the check's budget."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopExecution while an inline Map's iterations are waiting ends the history at
    ExecutionAborted, with no aborted, failed or succeeded event for the Map or its iterations;
    the same machine left to finish records each iteration and the Map as succeeded.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_arn = _state_machine(ctx, sfn, iam)

    control = _launch(ctx, sfn, sm_arn, 1)
    finished = _wait_for(ctx, lambda: sfn.describe_execution(executionArn=control),
                         lambda d: d["status"] != "RUNNING", "the control run's end")
    assert finished["status"] == "SUCCEEDED", f"the control run ended {finished['status']!r}"
    assert json.loads(finished["output"]) == [{"pause": 1, "n": 1}, {"pause": 1, "n": 2}], (
        f"the control Map output was {finished.get('output')!r}"
    )
    control_counts = Counter(_event_types(sfn, control))
    assert (control_counts["MapIterationSucceeded"], control_counts["MapStateSucceeded"]) == (2, 1), (
        f"control history counts: {dict(control_counts)!r}"
    )

    halted = _launch(ctx, sfn, sm_arn, 3600)
    assert halted != control, f"both runs were given executionArn {halted!r}"
    _wait_for(ctx, lambda: _event_types(sfn, halted),
              lambda types: types.count("WaitStateEntered") == 2, "both iterations waiting")
    sfn.stop_execution(executionArn=halted)
    final = _wait_for(ctx, lambda: sfn.describe_execution(executionArn=halted),
                      lambda d: d["status"] != "RUNNING", "the stopped run's end")
    assert final["status"] == "ABORTED", f"the stopped run ended {final['status']!r}"

    types = _wait_for(ctx, lambda: _event_types(sfn, halted),
                      lambda ts: bool(ts) and ts[-1] == "ExecutionAborted",
                      "the ExecutionAborted event")
    assert types[:4] == ["ExecutionStarted", "MapStateEntered", "MapStateStarted",
                         "MapIterationStarted"], f"stopped history types: {types!r}"
    assert Counter(types) == Counter({
        "ExecutionStarted": 1, "MapStateEntered": 1, "MapStateStarted": 1,
        "MapIterationStarted": 2, "WaitStateEntered": 2, "ExecutionAborted": 1,
    }), f"stopped history types: {types!r}"
    again = _event_types(sfn, halted)
    assert again == types, f"the ended history changed from {types!r} to {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
