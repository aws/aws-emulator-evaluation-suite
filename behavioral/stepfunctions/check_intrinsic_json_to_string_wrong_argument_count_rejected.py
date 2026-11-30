"""intrinsic-json-to-string-wrong-argument-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-to-string-wrong-argument-count-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_ONE = "States.JsonToString($.doc)"
_NONE = "States.JsonToString()"
_TWO = "States.JsonToString($.doc, $.extra)"
_ARITY_MSG = "Invalid arguments in States.JsonToString: only a single argument is allowed."

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _guarded(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes pass silently."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retire_machine(sfn, arn: str, budget_s: float) -> None:
    """Stop running executions, delete the machine and read it back until it is gone."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=arn, statusFilter="RUNNING")
    for page in pages:
        for execution in page["executions"]:
            sfn.stop_execution(executionArn=execution["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted state machine still reads {status!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_role_when_unused(iam, sfn, role: str, machines: list) -> None:
    """Delete the role only once no state machine made with it still exists, deleting or not."""
    for arn in machines:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError(f"role kept: a state machine using it still reads {status!r}")
    iam.delete_role(RoleName=role)


def _create_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the fresh execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the create loop always returns or raises")


def _finish(ctx, sfn, machine: str, payload: dict) -> tuple[str, dict]:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for case {payload['case']!r} never left RUNNING")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


def _assert_refused(sfn, arn: str, desc: dict, state: str, expr: str) -> None:
    """The execution fails with States.Runtime naming the call, and the state never exits."""
    assert desc["status"] == "FAILED", (
        f"{expr} must fail the execution, got status {desc['status']!r} output={desc.get('output')!r}"
    )
    assert desc.get("error") == "States.Runtime", (
        f"{expr} must fail with 'States.Runtime', got {desc.get('error')!r}"
    )
    tail = f"There was an error while evaluating the intrinsic function: {expr}. {_ARITY_MSG}"
    cause = desc.get("cause") or ""
    assert cause.endswith(tail), f"cause for {expr} should end with {tail!r}, got {cause!r}"
    assert desc.get("output") is None, f"{expr} left execution output {desc.get('output')!r}"

    events = _history(sfn, arn)
    entered = [e["stateEnteredEventDetails"]["name"] for e in events if "stateEnteredEventDetails" in e]
    exited = [e["stateExitedEventDetails"]["name"] for e in events if "stateExitedEventDetails" in e]
    assert state in entered, f"history never entered {state!r}; entered {entered!r}"
    assert state not in exited, f"{state!r} exited despite the failed {expr}; exited {exited!r}"
    last = events[-1]
    assert last["type"] == "ExecutionFailed", f"history ends with {last['type']!r}, not ExecutionFailed"
    assert last["executionFailedEventDetails"].get("error") == "States.Runtime", (
        f"ExecutionFailed event carries {last['executionFailedEventDetails']!r}"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonToString takes exactly one argument: with none or two it fails the execution with
    States.Runtime and the state never exits, while the one-argument call serializes the input.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-j2s-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_guarded(lambda: _delete_role_when_unused(iam, sfn, role, machines), "NoSuchEntity"))

    cases = {"Single": _ONE, "Empty": _NONE, "Pair": _TWO}
    definition = {
        "StartAt": "Pick",
        "States": {
            "Pick": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.case", "StringEquals": s, "Next": s} for s in cases],
            },
            **{s: {"Type": "Pass", "Parameters": {"text.$": e}, "End": True} for s, e in cases.items()},
        },
    }
    machine = _create_machine(
        sfn, ctx.unique_name("sim2real-j2s-"), json.dumps(definition), role_arn
    )
    machines.append(machine)
    ctx.on_cleanup(_guarded(lambda: _retire_machine(sfn, machine, 25.0), "StateMachineDoesNotExist"))

    token = ctx.unique_name("t-")
    doc = {"token": token, "nested": {"n": 7, "flag": True}, "list": [1, "x", None]}
    payload = {"doc": doc, "extra": {"other": 1}}

    _, good = _finish(ctx, sfn, machine, {**payload, "case": "Single"})
    assert good["status"] == "SUCCEEDED", (
        f"{_ONE} must succeed, got {good['status']!r} error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    text = json.loads(good["output"])["text"]
    assert isinstance(text, str), f"{_ONE} must produce a JSON string, got {text!r}"
    assert json.loads(text) == doc, f"{_ONE} produced {text!r}, which does not parse back to {doc!r}"

    for state, expr in (("Empty", _NONE), ("Pair", _TWO)):
        arn, desc = _finish(ctx, sfn, machine, {**payload, "case": state})
        _assert_refused(sfn, arn, desc, state, expr)

    # Every execution is terminal; the machine must be gone before its role may be deleted.
    _retire_machine(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 45.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
