"""state-machine-operations-given-an-execution-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "state-machine-operations-given-an-execution-arn-rejected"
GROUP = "state-machine-arn-required"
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
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
})
_WRONG_TYPE = "Invalid Arn: 'Resource type not valid in this context: execution'"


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


def _gone(sfn, arn: str) -> bool:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _status(sfn, arn: str):
    try:
        return sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return None
        raise


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    _poll(lambda: _gone(sfn, arn), bool, 240.0, "the state machine disappearing")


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


def _names(sfn, machine_arn: str) -> set:
    found = set()
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn):
        found.update(e["name"] for e in page["executions"])
    return found


def _shaped(arn, pattern: str, what: str) -> None:
    """Fail unless ``arn`` fully matches the documented ``pattern`` for what it names."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), f"{what} is not of its documented form: {arn!r}"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStateMachine, ListExecutions, StartExecution and DeleteStateMachine refuse an
    execution ARN with InvalidArn; no run starts and the machine survives until named by its own ARN.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concept-create-iam-advanced.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-smarn-")
    machine = ctx.unique_name("sim2real-sfn-smarn-")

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

    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, name="first", input="{}")["executionArn"]
    _shaped(exec_arn, rf"{states}:execution:{re.escape(machine)}:first", "the first execution ARN")
    first = _poll(lambda: sfn.describe_execution(executionArn=exec_arn),
                  lambda d: d["status"] != "RUNNING", 60.0, "the first run ending")
    assert first["status"] == "SUCCEEDED", f"the first run ended {first['status']!r}"

    refusals = {
        "DescribeStateMachine": _refusal(lambda: sfn.describe_state_machine(stateMachineArn=exec_arn)),
        "ListExecutions": _refusal(lambda: sfn.list_executions(stateMachineArn=exec_arn)),
        "StartExecution": _refusal(
            lambda: sfn.start_execution(stateMachineArn=exec_arn, name="second", input="{}")
        ),
        "DeleteStateMachine": _refusal(lambda: sfn.delete_state_machine(stateMachineArn=exec_arn)),
    }
    expected = {op: ("InvalidArn", _WRONG_TYPE) for op in refusals}
    assert refusals == expected, f"operations given the execution ARN answered {refusals!r}"

    described = sfn.describe_state_machine(stateMachineArn=machine_arn)
    assert (described["name"], described["status"]) == (machine, "ACTIVE"), (
        f"after the refused delete the machine reads {described['name']!r} {described['status']!r}"
    )
    runs = _names(sfn, machine_arn)
    assert runs == {"first"}, f"the refused start left runs {sorted(runs)!r}"

    second = sfn.start_execution(stateMachineArn=machine_arn, name="second", input="{}")["executionArn"]
    _shaped(second, rf"{states}:execution:{re.escape(machine)}:second", "the second execution ARN")
    done = _poll(lambda: sfn.describe_execution(executionArn=second),
                 lambda d: d["status"] != "RUNNING", 60.0, "the second run ending")
    assert done["status"] == "SUCCEEDED", f"the run started by the machine ARN ended {done['status']!r}"
    listed = _poll(lambda: _names(sfn, machine_arn), lambda n: "second" in n, 30.0,
                   "the second run being listed")
    assert listed == {"first", "second"}, f"ListExecutions by the machine ARN gave {sorted(listed)!r}"

    sfn.delete_state_machine(stateMachineArn=machine_arn)
    # Deletion runs in the background: once accepted, the machine never reads ACTIVE again.
    _poll(lambda: _status(sfn, machine_arn) != "ACTIVE", bool, 60.0,
          "the machine deleted by its own ARN leaving ACTIVE")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
