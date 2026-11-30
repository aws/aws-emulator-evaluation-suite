"""jsonata-merge-number-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-merge-number-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATE = "CombineParts"
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": _STATE,
    "States": {
        _STATE: {"Type": "Pass", "Output": "{% $merge($states.input.parts) %}", "End": True},
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(undo, *codes):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait_until_deleted(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete a state machine and read it back until AWS no longer knows it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-merge-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_ignore_missing(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return role["Arn"]


def _state_machine(ctx, sfn, role_arn: str) -> str:
    """Create the machine, retrying while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-merge-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore_missing(lambda a=arn: _wait_until_deleted(sfn, a),
                                   "StateMachineDoesNotExist"))
    return arn


def _finish(ctx, sfn, machine_arn: str, payload) -> dict:
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {described!r}")
        time.sleep(1)


def _history_types(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$merge given a number instead of an array of objects fails the execution with
    States.QueryEvaluationError, while arrays of objects and a lone object merge.
    """
    sfn = ctx.client("stepfunctions")
    machine = _state_machine(ctx, sfn, _execution_role(ctx))

    control = _finish(ctx, sfn, machine, {"parts": [{"a": 1}, {"b": 2}, {"a": 3}]})
    assert control["status"] == "SUCCEEDED", (
        f"merging an array of objects ended {control['status']!r}: {control.get('cause')!r}"
    )
    merged = json.loads(control["output"])
    assert merged == {"a": 3, "b": 2}, (
        f"$merge of [{{a:1}},{{b:2}},{{a:3}}] gave {merged!r}; a later key must win"
    )

    lone = _finish(ctx, sfn, machine, {"parts": {"only": "one"}})
    assert lone["status"] == "SUCCEEDED", (
        f"merging a single object ended {lone['status']!r}: {lone.get('cause')!r}"
    )
    assert json.loads(lone["output"]) == {"only": "one"}, (
        f"$merge of a lone object gave {lone['output']!r}, expected the object itself"
    )

    refused = _finish(ctx, sfn, machine, {"parts": 42})
    assert refused["status"] == "FAILED", (
        f"$merge of the number 42 ended {refused['status']!r} with output "
        f"{refused.get('output')!r}; expected FAILED"
    )
    assert refused.get("error") == "States.QueryEvaluationError", (
        f"$merge of a number failed with error {refused.get('error')!r}, "
        "expected 'States.QueryEvaluationError'"
    )
    assert "output" not in refused, f"a failed execution carried output {refused['output']!r}"
    events = _history_types(sfn, refused["executionArn"])
    assert "PassStateEntered" in events and "ExecutionFailed" in events, (
        f"the failed execution's history lacks the state entry or the failure: {events!r}"
    )
    assert "PassStateExited" not in events, (
        f"the Pass state exited although its Output could not be evaluated: {events!r}"
    )

    again = _finish(ctx, sfn, machine, {"parts": [{"x": True}, {"y": None}]})
    assert again["status"] == "SUCCEEDED", (
        f"the same machine with an array input after the failure ended {again['status']!r}"
    )
    assert json.loads(again["output"]) == {"x": True, "y": None}, (
        f"$merge of [{{x:true}},{{y:null}}] gave {again['output']!r}"
    )

    # The role outlives the machine: wait for the delete here, where the check's budget allows it.
    _wait_until_deleted(sfn, machine, budget_s=max(30.0, _time_left(ctx) - 90.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
