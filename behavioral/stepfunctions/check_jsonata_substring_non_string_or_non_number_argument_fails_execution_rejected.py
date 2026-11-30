"""jsonata-substring-non-string-or-non-number-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-substring-non-string-or-non-number-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "states.amazonaws.com"}}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine; wait until it is gone, or DELETING with no execution running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # A deleting state machine is removed once its executions finish; none may still run.
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"state machine {status} with {len(running)} execution(s) running"
                f" after {budget_s:.0f}s"
            )
        time.sleep(1)


def _machine(ctx, expression: str) -> str:
    """A JSONata state machine whose one Pass state outputs ``expression``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-jx-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": "Eval",
        "States": {"Eval": {"Type": "Pass", "Output": "{% " + expression + " %}", "End": True}},
    })
    name = ctx.unique_name("sim2real-jx-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(
        lambda a=arn: _drop_machine(sfn, a, max(10.0, min(60.0, _time_left(ctx) - 5))),
        "StateMachineDoesNotExist",
    ))
    return arn


def _execute(ctx, arn: str, payload) -> tuple[dict, list]:
    """Start one execution, poll it to a terminal status, return it and its history."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(0.5)
    history = [
        event
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
        for event in page["events"]
    ]
    return desc, history


_EXPR = "$substring($states.input.text, $states.input.start, $states.input.length)"


def _signature_cause(argument: int) -> str:
    return (
        "An error occurred while executing the state 'Eval' (entered at the event id #2). The "
        f"JSONata expression '{_EXPR}' specified for the field 'Output' threw an error during "
        f"evaluation. T0410: Argument {argument} of function \"substring\" does not match "
        "function signature"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$substring fails the execution with States.QueryEvaluationError when its string argument is a
    number or its start is a string, while a string with a positive or negative start is sliced.
    A number first argument is matched against the signature as if the string came from context.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    arn = _machine(ctx, _EXPR)

    for start, expected in ((6, "World"), (-5, "World"), (0, "Hello")):
        desc, _ = _execute(ctx, arn, {"text": "Hello World", "start": start, "length": 5})
        assert desc["status"] == "SUCCEEDED", f"start {start!r} ended {desc['status']!r}: {desc!r}"
        got = json.loads(desc["output"])
        assert got == expected, f"start {start!r} gave {got!r}, expected {expected!r}"

    refused = (
        ({"text": 1234567, "start": 1, "length": 3}, 3),
        ({"text": "Hello World", "start": "6", "length": 5}, 2),
    )
    for payload, argument in refused:
        desc, history = _execute(ctx, arn, payload)
        got = (desc["status"], desc.get("error"), desc.get("cause"))
        want = ("FAILED", "States.QueryEvaluationError", _signature_cause(argument))
        assert got == want, f"input {payload!r} gave {got!r}, expected {want!r}"
        assert "output" not in desc, f"input {payload!r} still produced {desc.get('output')!r}"
        types = [e["type"] for e in history]
        assert "PassStateExited" not in types, f"the state exited for {payload!r}: {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
