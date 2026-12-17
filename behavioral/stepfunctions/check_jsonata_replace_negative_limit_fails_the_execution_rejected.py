"""jsonata-replace-negative-limit-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-replace-negative-limit-fails-the-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_EXPR = "$replace($states.input.text, 'a', 'b', $states.input.limit)"

_MACHINE = {
    "QueryLanguage": "JSONata",
    "StartAt": "Cap",
    "States": {
        "Cap": {"Type": "Pass", "Output": {"v": "{% " + _EXPR + " %}"}, "Next": "Tail"},
        "Tail": {"Type": "Pass", "End": True},
    },
}


def _gone_ok(undo, *gone_codes: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_s(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 5.0))


def _drop_machine(ctx, sfn, arn: str, ceiling: float) -> None:
    """Delete the machine, then read it until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    waited = _wait_s(ctx, ceiling)
    stop = time.monotonic() + waited
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"state machine still {status!r} {waited:.0f}s after its delete")
        time.sleep(2)


def _drop_role(sfn, iam, role: str, arn_box: list) -> None:
    """Delete the role only once its machine no longer describes; otherwise keep it and say so."""
    for arn in arn_box:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
        else:
            raise AssertionError(f"role kept: its state machine is still {status!r}")
    iam.delete_role(RoleName=role)


def _machine(ctx, iam, sfn) -> str:
    """A STANDARD JSONata machine on a fresh role that only Step Functions may assume."""
    role = ctx.unique_name("sim2real-sfn-limit-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    arn_box: list = []
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(sfn, iam, role, arn_box), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-limit-"), definition=json.dumps(_MACHINE),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    arn_box.append(arn)
    ctx.on_cleanup(_gone_ok(lambda: _drop_machine(ctx, sfn, arn, 50.0), "StateMachineDoesNotExist"))
    return arn


def _execute(ctx, sfn, arn: str, payload: dict) -> tuple[dict, list]:
    """Start one execution, poll it out of RUNNING, and return it with its entered states."""
    run_arn = sfn.start_execution(
        stateMachineArn=arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )["executionArn"]
    stop = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"execution on {payload!r} still RUNNING at the deadline")
        time.sleep(1)
    events = [
        e for page in sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
        for e in page["events"]
    ]
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"] == "PassStateEntered"]
    return desc, entered


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$replace with a negative limit fails the state with States.QueryEvaluationError (D3011) and
    enters no later state, while a limit of 0 leaves the text alone and a limit of 1 swaps one match.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    arn = _machine(ctx, ctx.client("iam"), sfn)

    for limit, want in ((0, "aaa"), (1, "baa")):
        ok, entered = _execute(ctx, sfn, arn, {"text": "aaa", "limit": limit})
        assert ok["status"] == "SUCCEEDED", (
            f"limit {limit} ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}"
        )
        assert json.loads(ok["output"]) == {"v": want}, (
            f"$replace('aaa', 'a', 'b', {limit}) output {ok['output']!r}, expected {{'v': {want!r}}}"
        )
        assert entered == ["Cap", "Tail"], f"limit {limit} entered {entered!r}, expected Cap, Tail"

    bad, entered = _execute(ctx, sfn, arn, {"text": "aaa", "limit": -1})
    cause = (
        "An error occurred while executing the state 'Cap' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/v' threw an error "
        "during evaluation. D3011: Fourth argument of replace function must evaluate to a positive "
        "number"
    )
    got = (bad["status"], bad.get("error"), bad.get("cause"))
    assert got == ("FAILED", "States.QueryEvaluationError", cause), (
        f"$replace with limit -1 ended {got!r}"
    )
    assert "output" not in bad, f"the failed execution carried output {bad.get('output')!r}"
    assert entered == ["Cap"], f"after the refused $replace the execution entered {entered!r}"

    # A deleted machine lingers as DELETING for a while; retire it here, where the budget allows.
    _drop_machine(ctx, sfn, arn, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
