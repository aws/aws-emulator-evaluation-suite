"""string-split-wrong-argument-count-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-split-wrong-argument-count-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

# Each arity has its own state, so a failure names the call it evaluated.
_CALLS = {
    "Two": "States.StringSplit($.line, '|')",
    "One": "States.StringSplit($.line)",
    "Three": "States.StringSplit($.line, '|', '|')",
}
_DEFINITION = {
    "StartAt": "Arity",
    "States": {
        "Arity": {
            "Type": "Choice",
            "Choices": [
                {"Variable": "$.arity", "NumericEquals": 1, "Next": "One"},
                {"Variable": "$.arity", "NumericEquals": 3, "Next": "Three"},
            ],
            "Default": "Two",
        },
        **{state: {"Type": "Pass", "Parameters": {"parts.$": call}, "End": True}
           for state, call in _CALLS.items()},
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _absent_ok(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _create(ctx, sfn, role_arn: str) -> str:
    """The STANDARD machine on the check's role, retried only while that role's trust propagates."""
    name = ctx.unique_name("sim2real-split-arity-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 12.0))
            continue
        ctx.on_cleanup(_absent_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                  "StateMachineDoesNotExist"))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _run_with(ctx, sfn, sm_arn: str, arity: int) -> tuple[str, dict]:
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name(f"arity{arity}-"),
        input=json.dumps({"arity": arity, "line": "a|b|c"}),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution did not finish before the deadline: {desc['status']!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.StringSplit takes exactly a string and a delimiter: called with one or with three
    arguments it fails the execution with States.Runtime, while the two-argument call splits.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-split-arity-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_absent_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    sm_arn = _create(ctx, sfn, role_arn)

    _, two = _run_with(ctx, sfn, sm_arn, 2)
    assert two["status"] == "SUCCEEDED", (
        f"the two-argument split must succeed, got {two['status']!r} cause={two.get('cause')!r}"
    )
    parts = json.loads(two["output"])["parts"]
    assert parts == ["a", "b", "c"], f"StringSplit('a|b|c', '|') must give a, b, c, got {parts!r}"

    for arity, state in ((1, "One"), (3, "Three")):
        exec_arn, desc = _run_with(ctx, sfn, sm_arn, arity)
        events = []
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
            events.extend(page["events"])
        entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
                   and e["stateEnteredEventDetails"]["name"] == state]
        assert len(entered) == 1, f"expected one PassStateEntered for {state}, got {entered!r}"
        want = (
            "FAILED",
            "States.Runtime",
            f"An error occurred while executing the state '{state}' (entered at the event id "
            f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
            f"{_CALLS[state]}. Invalid arguments in States.StringSplit",
        )
        got = (desc["status"], desc.get("error"), desc.get("cause"))
        assert got == want, f"{arity} argument(s): expected {want!r}, got {got!r}"
        exits = [e["id"] for e in events if e["type"] == "PassStateExited"]
        assert exits == [], f"the failing {state} state must not exit, got exit events {exits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
