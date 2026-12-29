"""stop-execution-given-its-state-machine-arn-rejected-and-run-keeps-running."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-execution-given-its-state-machine-arn-rejected-and-run-keeps-running"
GROUP = "execution-arn-required"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(read, done, budget_s: float, what: str):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    _poll(lambda: sfn.describe_execution(executionArn=arn)["status"],
          lambda s: s != "RUNNING", 60.0, "the execution stopping")


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + 240.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("state machine still describable 240s after its delete")
        time.sleep(2)


def _create_machine(sfn, **kwargs) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(**kwargs)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _event_types(sfn, arn: str) -> list:
    types = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        types.extend(e["type"] for e in page["events"])
    return types


def _shaped(arn, pattern: str, what: str) -> None:
    """Fail unless ``arn`` fully matches the documented ``pattern`` for what it names."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), f"{what} is not of its documented form: {arn!r}"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopExecution named with the execution's state machine ARN is refused InvalidArn and the
    run, parked on an activity nobody polls, keeps running; its execution ARN then aborts it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concept-create-iam-advanced.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-stoparn-")
    machine = ctx.unique_name("sim2real-sfn-stoparn-")
    activity_name = ctx.unique_name("sim2real-sfn-stoparn-act-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", "the role ARN")
    states = rf"arn:{re.escape(role_arn.split(':')[1])}:states:{re.escape(ctx.region)}:{ctx.account}"

    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    _shaped(activity_arn, rf"{states}:activity:{re.escape(activity_name)}", "the activity ARN")

    definition = json.dumps({
        "StartAt": "Park",
        "TimeoutSeconds": 600,
        "States": {"Park": {"Type": "Task", "Resource": activity_arn, "End": True}},
    })
    machine_arn = _create_machine(
        sfn, name=machine, definition=definition, roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, machine_arn), "StateMachineDoesNotExist"))
    _shaped(machine_arn, rf"{states}:stateMachine:{re.escape(machine)}", "the state machine ARN")

    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, name="parked", input="{}")["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, exec_arn), "ExecutionDoesNotExist"))
    _shaped(exec_arn, rf"{states}:execution:{re.escape(machine)}:parked", "the execution ARN")

    # The run is parked once the activity has been scheduled; it cannot move on from there.
    _poll(lambda: _event_types(sfn, exec_arn), lambda t: "ActivityScheduled" in t, 60.0,
          "the activity task being scheduled")

    got = _refusal(lambda: sfn.stop_execution(executionArn=machine_arn, error="Halt", cause="wrong arn"))
    assert got == ("InvalidArn", "Invalid Arn: 'Resource type not valid in this context: stateMachine'"), (
        f"StopExecution with the state machine ARN answered {got!r}"
    )

    after = sfn.describe_execution(executionArn=exec_arn)
    assert after["status"] == "RUNNING" and "stopDate" not in after, (
        f"the refused stop changed the run: status {after['status']!r}, stopDate {after.get('stopDate')!r}"
    )
    history = _event_types(sfn, exec_arn)
    assert "ExecutionAborted" not in history, f"the refused stop left an abort in history: {history!r}"

    stopped = sfn.stop_execution(executionArn=exec_arn, error="Halt", cause="right arn")
    assert "stopDate" in stopped, f"StopExecution with the execution ARN returned {stopped!r}"
    final = _poll(lambda: sfn.describe_execution(executionArn=exec_arn),
                  lambda d: d["status"] != "RUNNING", 60.0, "the run aborting")
    assert (final["status"], final.get("error"), final.get("cause")) == ("ABORTED", "Halt", "right arn"), (
        f"after StopExecution by execution ARN the run reads {final['status']!r}, "
        f"error {final.get('error')!r}, cause {final.get('cause')!r}"
    )
    history = _event_types(sfn, exec_arn)
    assert history[-1] == "ExecutionAborted", f"history ends {history[-3:]!r}, not with the abort"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
