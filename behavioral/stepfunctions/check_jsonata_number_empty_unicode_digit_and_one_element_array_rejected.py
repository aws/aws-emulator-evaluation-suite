"""jsonata-number-empty-unicode-digit-and-one-element-array-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-number-empty-unicode-digit-and-one-element-array-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_EXPR = "$number($states.input.v)"

_TRUST_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _cleanup_call(fn, *missing_codes):
    """Wrap a delete so a failure raises unless AWS says the resource is already gone."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _delete_machine_and_wait(sfn, arn, limit_s):
    """Delete the state machine, then poll until it is gone before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = time.monotonic() + limit_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"state machine still present {limit_s:.0f}s after delete")
        time.sleep(2)


def _run_once(ctx, sfn, machine, value):
    """Start one execution with ``{"v": value}`` and describe it until it is no longer RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"v": value}))["executionArn"]
    until = time.monotonic() + max(15.0, _time_left(ctx) - 45.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"execution for {value!r} never left RUNNING")
        time.sleep(1)


def _entered_states(sfn, execution_arn):
    """Names of every state the execution history shows as entered."""
    names = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            detail = event.get("stateEnteredEventDetails")
            if detail:
                names.append(detail["name"])
    return names


def _cause(detail):
    return (
        "An error occurred while executing the state 'Cast' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/n' threw an error "
        f"during evaluation. {detail}"
    )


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
    """JSONata $number casts "0", "-0" and 0 to the JSON integer 0 (never -0) and true to 1,
    but fails the execution with States.QueryEvaluationError for "", an Arabic-Indic digit
    and a one-element array.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-num-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines = []
    ctx.on_cleanup(_cleanup_call(
        lambda: _delete_role_once_machines_gone(sfn, iam, role, machines), "NoSuchEntity"))

    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Cast",
        "States": {
            "Cast": {"Type": "Pass", "Output": {"n": "{% " + _EXPR + " %}"}, "Next": "Done"},
            "Done": {"Type": "Succeed"},
        },
    }
    # IAM may not yet let Step Functions assume a role created moments ago.
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-num-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    machines.append(machine)
    ctx.on_cleanup(_cleanup_call(lambda: _delete_machine_and_wait(sfn, machine, 40.0),
                                 "StateMachineDoesNotExist"))

    # Each number is read back as its raw JSON token, so a bool, float, string or -0 fails.
    for value, want in [("0", "0"), ("-0", "0"), (0, "0"), (True, "1")]:
        desc = _run_once(ctx, sfn, machine, value)
        assert desc["status"] == "SUCCEEDED", (
            f"$number({value!r}) ended {desc['status']!r}: {desc.get('error')!r} "
            f"{desc.get('cause')!r}"
        )
        got = json.loads(desc["output"], parse_int=lambda t: ("int", t),
                         parse_float=lambda t: ("float", t))["n"]
        assert got == ("int", want), (
            f"$number({value!r}) gave {got!r}, expected the JSON integer {want}"
        )
        assert "Done" in _entered_states(sfn, desc["executionArn"]), (
            f"the state after a successful $number({value!r}) was never entered"
        )

    arabic_seven = "\u0667"
    refused = [
        ("", 'D3030: Unable to cast value to a number: ""'),
        (arabic_seven, f'D3030: Unable to cast value to a number: "{arabic_seven}"'),
        (["7"], 'T0410: Argument 1 of function "number" does not match function signature'),
    ]
    for value, detail in refused:
        desc = _run_once(ctx, sfn, machine, value)
        got = (desc["status"], desc.get("error"), desc.get("cause"))
        want = ("FAILED", "States.QueryEvaluationError", _cause(detail))
        assert got == want, f"$number({value!r}) ended {got!r}, expected {want!r}"
        assert "output" not in desc, f"$number({value!r}) still produced output {desc['output']!r}"
        entered = _entered_states(sfn, desc["executionArn"])
        assert entered == ["Cast"], (
            f"after $number({value!r}) failed, the history entered {entered!r}, expected only Cast"
        )

    # Deleting a state machine finishes in the background; the role must outlive it.
    _delete_machine_and_wait(sfn, machine, max(30.0, _time_left(ctx) - 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
