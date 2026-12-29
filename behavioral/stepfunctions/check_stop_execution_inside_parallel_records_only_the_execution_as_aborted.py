"""stop-execution-inside-parallel-records-only-the-execution-as-aborted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-execution-inside-parallel-records-only-the-execution-as-aborted"
GROUP = "execution-lifecycle"
SERVICES = ["stepfunctions"]

_STOP_ERROR = "Halt.ParallelInFlight"
_STOP_CAUSE = "the run was stopped while both branches were holding"

_DEFINITION = {
    "StartAt": "Fork",
    "States": {
        "Fork": {
            "Type": "Parallel",
            "End": True,
            "Branches": [
                {"StartAt": "HoldLeft",
                 "States": {"HoldLeft": {"Type": "Wait", "SecondsPath": "$.hold", "End": True}}},
                {"StartAt": "HoldRight",
                 "States": {"HoldRight": {"Type": "Wait", "SecondsPath": "$.hold", "End": True}}},
            ],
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


def _delete_machine_and_wait(sfn, arn: str) -> None:
    """Delete the machine, then read until it is gone, so its role outlives the deletion."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine was still present 120s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine forking two Wait branches, under its own permissionless role."""
    role = ctx.unique_name("sim2real-sfn-par-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-par-")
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
    ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
    expected = (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                rf":stateMachine:{re.escape(name)}")
    assert re.fullmatch(expected, arn), f"CreateStateMachine returned stateMachineArn {arn!r}"
    return arn


def _start(ctx, sfn, sm_arn: str, hold: int) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn,
                                   input=json.dumps({"hold": hold}))["executionArn"]
    ctx.on_cleanup(lambda: _stop_if_running(sfn, exec_arn))
    prefix = sm_arn.replace(":stateMachine:", ":execution:", 1)
    assert re.fullmatch(rf"{re.escape(prefix)}:[^:]+", exec_arn), (
        f"StartExecution returned executionArn {exec_arn!r}"
    )
    return exec_arn


def _stop_if_running(sfn, exec_arn: str) -> None:
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _history(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


def _poll(ctx, read, done, what: str):
    """``read()`` until ``done(value)``, reading first and every 2 s, within the check's budget."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopExecution while a Parallel state's branches are still running ends the history at
    ExecutionAborted with the stop's error and cause, recording no abort, exit or success for the
    Parallel or its Wait states; the same machine left to finish records ParallelStateSucceeded.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_arn = _machine(ctx, sfn, iam)

    control = _start(ctx, sfn, sm_arn, 1)
    done = _poll(ctx, lambda: sfn.describe_execution(executionArn=control),
                 lambda d: d["status"] != "RUNNING", "the control run's end")
    assert done["status"] == "SUCCEEDED", f"the control run ended {done['status']!r}"
    assert json.loads(done["output"]) == [{"hold": 1}, {"hold": 1}], (
        f"the control Parallel output was {done.get('output')!r}"
    )
    control_types = [e["type"] for e in _history(sfn, control)]
    assert control_types.count("ParallelStateSucceeded") == 1, f"control: {control_types!r}"
    assert "ParallelStateAborted" not in control_types, f"control: {control_types!r}"

    stopped = _start(ctx, sfn, sm_arn, 3600)
    assert stopped != control, f"both runs were given executionArn {stopped!r}"
    _poll(ctx, lambda: [e["type"] for e in _history(sfn, stopped)],
          lambda types: types.count("WaitStateEntered") == 2, "both branches holding")
    sfn.stop_execution(executionArn=stopped, error=_STOP_ERROR, cause=_STOP_CAUSE)
    final = _poll(ctx, lambda: sfn.describe_execution(executionArn=stopped),
                  lambda d: d["status"] != "RUNNING", "the stopped run's end")
    assert final["status"] == "ABORTED", f"the stopped run ended {final['status']!r}"
    assert "output" not in final, f"an aborted run reported output {final.get('output')!r}"

    events = _poll(ctx, lambda: _history(sfn, stopped),
                   lambda evs: bool(evs) and evs[-1]["type"] == "ExecutionAborted",
                   "the ExecutionAborted event")
    types = [e["type"] for e in events]
    assert types == ["ExecutionStarted", "ParallelStateEntered", "ParallelStateStarted",
                     "WaitStateEntered", "WaitStateEntered", "ExecutionAborted"], (
        f"stopped history types: {types!r}"
    )
    again = [e["type"] for e in _history(sfn, stopped)]
    assert again == types, f"the ended history changed from {types!r} to {again!r}"
    details = events[-1].get("executionAbortedEventDetails", {})
    assert (details.get("error"), details.get("cause")) == (_STOP_ERROR, _STOP_CAUSE), (
        f"ExecutionAborted details were {details!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
