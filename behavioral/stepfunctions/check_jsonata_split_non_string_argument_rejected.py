"""jsonata-split-non-string-argument-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-split-non-string-argument-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_SPLIT = "$split($states.input.text, ',')"

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _unless_missing(action, *missing):
    """A cleanup whose errors propagate, apart from the resource's not-found codes."""

    def act() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return act


def _machine_gone(sfn, arn, cap_s):
    """Delete the state machine and wait for its describe to fail before the role is deleted."""
    sfn.delete_state_machine(stateMachineArn=arn)
    limit = time.monotonic() + cap_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"state machine still present {cap_s:.0f}s after its delete")
        time.sleep(2)


def _settle(ctx, sfn, execution_arn):
    """DescribeExecution polled until the execution has reached a terminal status."""
    limit = time.monotonic() + max(15.0, _time_left(ctx) - 45.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError("execution did not finish before the wait ran out")
        time.sleep(1)


def _history_types(sfn, execution_arn):
    """(event type, entered state name or None) for each history event, in order."""
    seen = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            entered = event.get("stateEnteredEventDetails") or {}
            seen.append((event["type"], entered.get("name")))
    return seen


def _delete_role_once_machines_gone(sfn, iam, role_name, machines):
    """Delete the role only when none of its state machines still describes; else keep it."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
            continue
        raise AssertionError("role kept: a state machine using it is still being deleted")
    iam.delete_role(RoleName=role_name)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $split given a number, a boolean or an array instead of a string fails the
    execution with States.QueryEvaluationError (T0410), while a string splits into its pieces.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-split-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines = []
    ctx.on_cleanup(_unless_missing(
        lambda: _delete_role_once_machines_gone(sfn, iam, role, machines), "NoSuchEntity"))

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Cut",
        "States": {
            "Cut": {"Type": "Pass", "Output": {"pieces": "{% " + _SPLIT + " %}"}, "Next": "Tally"},
            "Tally": {
                "Type": "Pass",
                "Output": {"count": "{% $count($states.input.pieces) %}"},
                "End": True,
            },
        },
    }
    # A role created moments ago may not be assumable by Step Functions yet.
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-split-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(machine)
    ctx.on_cleanup(_unless_missing(lambda: _machine_gone(sfn, machine, 40.0),
                                   "StateMachineDoesNotExist"))

    token = ctx.unique_name("tok-")
    pieces = [token, "", f"{token}-tail"]
    ok = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"text": ",".join(pieces)}))
    desc = _settle(ctx, sfn, ok["executionArn"])
    assert desc["status"] == "SUCCEEDED", (
        f"splitting a string ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == {"count": len(pieces)}, (
        f"the state after $split saw output {desc['output']!r}, expected count {len(pieces)}"
    )
    entered = [name for _, name in _history_types(sfn, ok["executionArn"]) if name]
    assert entered == ["Cut", "Tally"], f"a string split entered {entered!r}, expected Cut, Tally"

    empty = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"text": ""}))
    desc = _settle(ctx, sfn, empty["executionArn"])
    got_empty = (desc["status"], json.loads(desc.get("output") or "null"))
    assert got_empty == ("SUCCEEDED", {"count": 1}), (
        f"splitting the empty string ended {desc['status']!r} with {desc.get('output')!r}, "
        "expected one empty piece"
    )

    want_cause = (
        "An error occurred while executing the state 'Cut' (entered at the event id #2). "
        f"The JSONata expression '{_SPLIT}' specified for the field 'Output/pieces' threw an "
        'error during evaluation. T0410: Argument 1 of function "split" does not match '
        "function signature"
    )
    for wrong in (42, True, [f"{token},x"]):
        bad = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"text": wrong}))
        desc = _settle(ctx, sfn, bad["executionArn"])
        got = (desc["status"], desc.get("error"), desc.get("cause"))
        want = ("FAILED", "States.QueryEvaluationError", want_cause)
        assert got == want, f"$split of {wrong!r} ended {got!r}, expected {want!r}"
        history = _history_types(sfn, bad["executionArn"])
        entered = [name for _, name in history if name]
        assert entered == ["Cut"], f"$split of {wrong!r} went on to enter {entered!r}"
        assert history[-1][0] == "ExecutionFailed", (
            f"the history of $split on {wrong!r} ended with {history[-1][0]!r}, not ExecutionFailed"
        )

    # Deleting a state machine finishes in the background; the role must outlive it.
    _machine_gone(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
