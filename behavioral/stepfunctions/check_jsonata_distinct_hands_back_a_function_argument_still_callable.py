"""jsonata-distinct-hands-back-a-function-argument-still-callable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-distinct-hands-back-a-function-argument-still-callable"
GROUP = "jsonata-functions"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# Each field passes $distinct a value that is not an array; the function-typed ones are then
# inspected with $type or applied, since a function value itself has no JSON form.
_FIELDS = {
    "builtinKind": "$type($distinct($uppercase))",
    "builtinApplied": "($kept := $distinct($uppercase); $kept($states.input.word))",
    "lambdaKind": "$type($distinct(function($v) { $v * 2 }))",
    "lambdaApplied": "($kept := $distinct(function($v) { $v * 2 }); $kept($states.input.n))",
    "arrayControl": "$distinct($states.input.items)",
}
_INPUT = {"word": "relay", "n": 21, "items": [4, 9, 4, 1, 9]}
_EXPECTED = {
    "builtinKind": "function",
    "builtinApplied": "RELAY",
    "lambdaKind": "function",
    "lambdaApplied": 42,
    "arrayControl": [4, 9, 1],
}


def _swallow_missing(undo, *missing_codes):
    """A cleanup that runs ``undo``; it returns quietly only on the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution still running."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(8):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        time.sleep(2)
    raise AssertionError("state machine neither gone nor idle in DELETING 16 s after its delete")


def _make_machine(ctx, sfn, role_arn: str) -> str:
    """Create the JSONata machine; the fresh role may not be assumable for a few seconds."""
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Probe",
        "States": {
            "Probe": {
                "Type": "Pass",
                "Output": {k: "{% " + expr + " %}" for k, expr in _FIELDS.items()},
                "End": True,
            }
        },
    }
    name = ctx.unique_name("sim2real-sfn-distfn-")
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, type="STANDARD",
                definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and read DescribeExecution until it leaves RUNNING."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    limit = time.monotonic() + max(20.0, min(120.0, (ctx.time_left() or 150.0) - 40.0))
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > limit:
            raise AssertionError(f"execution never left RUNNING; last status {seen['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$distinct given a function, built-in or lambda, returns that same function, still callable,
    rather than failing on the non-array argument; an array argument loses its repeats.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-distfn-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine_arn = _make_machine(ctx, sfn, role_arn)
    ctx.on_cleanup(_swallow_missing(
        lambda: _remove_machine(sfn, machine_arn), "StateMachineDoesNotExist"))

    done = _finish(ctx, sfn, machine_arn, _INPUT)
    assert done["status"] == "SUCCEEDED", (
        f"status {done['status']!r}, error {done.get('error')!r}, cause {done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert out == _EXPECTED, f"$distinct results {out!r}, expected {_EXPECTED!r}"
    assert type(out["lambdaApplied"]) is int, f"42 came back as {out['lambdaApplied']!r}"

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=done["executionArn"])
    kinds = [event["type"] for page in pages for event in page["events"]]
    assert "PassStateExited" in kinds and "ExecutionSucceeded" in kinds, (
        f"history event types {kinds!r} lack the Pass exit or the success"
    )
    assert "EvaluationFailed" not in kinds, f"an evaluation failed in history {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
