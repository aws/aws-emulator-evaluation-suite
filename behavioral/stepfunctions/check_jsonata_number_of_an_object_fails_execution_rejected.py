"""jsonata-number-of-an-object-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-number-of-an-object-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 420

_STATE = "CastToNumber"
_EXPR = "$number($states.input.amount)"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _states_role(ctx) -> str:
    """A role only the Step Functions principal may assume; the Pass-only machine needs no grant."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-numcast-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _gone(sfn, arn: str) -> None:
    """Delete the machine and wait until DescribeStateMachine no longer finds it, so its role
    outlives it; a STANDARD machine can stay DELETING for minutes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {_DELETE_WAIT_S}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _standard_machine(ctx, sfn, definition: dict) -> str:
    """Create a STANDARD machine, retrying while the new role is not yet assumable."""
    role_arn = _states_role(ctx)
    name = ctx.unique_name("sim2real-sfn-numcast-")
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM exposes no readiness signal for a fresh role's trust policy.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda a=arn: _gone(sfn, a), "StateMachineDoesNotExist"))
    return arn


def _finished(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and return DescribeExecution once it leaves RUNNING."""
    started = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload),
    )
    deadline = time.monotonic() + max(15.0, _time_left(ctx) - 60)
    while True:
        seen = sfn.describe_execution(executionArn=started["executionArn"])
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {seen!r}")
        time.sleep(1)


def _events(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $number casts a numeric string or a boolean, but an object argument fails the
    execution with States.QueryEvaluationError and the Pass state never produces output.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {
            "Type": "Pass",
            "Output": {"amount": "{% " + _EXPR + " %}",
                       "flag": "{% $number($states.input.flag) %}"},
            "End": True,
        }},
    }
    machine = _standard_machine(ctx, sfn, definition)

    good = _finished(ctx, sfn, machine, {"amount": "12.5", "flag": True})
    assert good["status"] == "SUCCEEDED", (
        f"a numeric string and a boolean are legal $number arguments, got {good['status']!r} "
        f"error={good.get('error')!r} cause={good.get('cause')!r}"
    )
    out = json.loads(good["output"])
    # JSON true and 1 compare equal in Python, so the cast is proven by the decoded types.
    assert out == {"amount": 12.5, "flag": 1}, (
        f"$number('12.5') and $number(true) gave {good['output']!r}"
    )
    assert type(out["amount"]) is float and type(out["flag"]) is int, (
        f"$number must return numbers, not the string or boolean it was given: {good['output']!r}"
    )

    bad = _finished(ctx, sfn, machine, {"amount": {"value": 12.5}, "flag": True})
    assert bad["status"] == "FAILED", (
        f"$number of an object must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    # The state is the first one entered, so its PassStateEntered event is id 2.
    want_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/amount' threw an "
        'error during evaluation. T0410: Argument 1 of function "number" does not match '
        "function signature"
    )
    assert (bad.get("error"), bad.get("cause")) == ("States.QueryEvaluationError", want_cause), (
        f"error/cause were {(bad.get('error'), bad.get('cause'))!r}"
    )
    assert "output" not in bad, f"a failed execution reported output {bad['output']!r}"

    history = _events(sfn, bad["executionArn"])
    kinds = [e["type"] for e in history]
    assert "PassStateExited" not in kinds, f"the Pass state exited despite the failure: {kinds!r}"
    assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}, not ExecutionFailed"
    failed = history[-1]["executionFailedEventDetails"]
    assert failed.get("error") == "States.QueryEvaluationError", (
        f"the ExecutionFailed event carries error {failed.get('error')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
