"""redrive-and-describe-for-execution-given-state-machine-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-and-describe-for-execution-given-state-machine-arn-rejected"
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
_DEFINITION = json.dumps({
    "StartAt": "Note",
    "States": {
        "Note": {"Type": "Pass", "Next": "Stop"},
        "Stop": {"Type": "Fail", "Error": "Halted", "Cause": "the run always ends here"},
    },
})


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


def _ended(sfn, arn: str, redrives: int) -> dict:
    """DescribeExecution once the run has ended after ``redrives`` successful redrives."""
    return _poll(
        lambda: sfn.describe_execution(executionArn=arn),
        lambda d: d["status"] != "RUNNING" and d.get("redriveCount", 0) == redrives,
        90.0, f"the run ending after {redrives} redrive(s)",
    )


def _shaped(arn, pattern: str, what: str) -> None:
    """Fail unless ``arn`` fully matches the documented ``pattern`` for what it names."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), f"{what} is not of its documented form: {arn!r}"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RedriveExecution and DescribeStateMachineForExecution refuse the state machine ARN with
    InvalidArn; the failed run is not redriven until RedriveExecution names its execution ARN.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-rdarn-")
    machine = ctx.unique_name("sim2real-sfn-rdarn-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", "the role ARN")
    states = rf"arn:{re.escape(role_arn.split(':')[1])}:states:{re.escape(ctx.region)}:{ctx.account}"

    machine_arn = _create_machine(
        sfn, name=machine, definition=_DEFINITION, roleArn=role_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, machine_arn), "StateMachineDoesNotExist"))
    _shaped(machine_arn, rf"{states}:stateMachine:{re.escape(machine)}", "the state machine ARN")

    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, name="halts", input="{}")["executionArn"]
    _shaped(exec_arn, rf"{states}:execution:{re.escape(machine)}:halts", "the execution ARN")
    failed = _ended(sfn, exec_arn, 0)
    assert (failed["status"], failed.get("error"), failed.get("redriveStatus")) == (
        "FAILED", "Halted", "REDRIVABLE"), (
        f"the first run reads {failed['status']!r} {failed.get('error')!r} {failed.get('redriveStatus')!r}"
    )

    wrong = "Invalid Arn: 'Resource type not valid in this context: stateMachine'"
    refusals = {
        "RedriveExecution": _refusal(lambda: sfn.redrive_execution(executionArn=machine_arn)),
        "DescribeStateMachineForExecution": _refusal(
            lambda: sfn.describe_state_machine_for_execution(executionArn=machine_arn)
        ),
    }
    assert refusals == {op: ("InvalidArn", wrong) for op in refusals}, (
        f"execution operations given the state machine ARN answered {refusals!r}"
    )

    unchanged = sfn.describe_execution(executionArn=exec_arn)
    assert (unchanged["status"], unchanged.get("redriveCount")) == ("FAILED", 0), (
        f"the refused redrive changed the run: {unchanged['status']!r}, "
        f"redriveCount {unchanged.get('redriveCount')!r}"
    )
    history = _event_types(sfn, exec_arn)
    assert "ExecutionRedriven" not in history, f"the refused redrive left history {history!r}"

    owner = sfn.describe_state_machine_for_execution(executionArn=exec_arn)
    assert owner["stateMachineArn"] == machine_arn, (
        f"DescribeStateMachineForExecution by execution ARN named {owner['stateMachineArn']!r}"
    )
    sfn.redrive_execution(executionArn=exec_arn)
    redriven = _ended(sfn, exec_arn, 1)
    assert (redriven["status"], redriven.get("error")) == ("FAILED", "Halted"), (
        f"after the redrive the run reads {redriven['status']!r} {redriven.get('error')!r}"
    )
    history = _event_types(sfn, exec_arn)
    assert history.count("ExecutionRedriven") == 1 and history.count("ExecutionFailed") == 2, (
        f"history after one redrive holds {history!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
