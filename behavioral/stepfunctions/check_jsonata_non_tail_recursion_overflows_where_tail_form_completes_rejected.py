"""jsonata-non-tail-recursion-overflows-where-tail-form-completes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-non-tail-recursion-overflows-where-tail-form-completes-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_PASSED = ["ExecutionStarted", "PassStateEntered", "PassStateExited", "ExecutionSucceeded"]
_EVAL_FAILED = ["ExecutionStarted", "PassStateEntered", "EvaluationFailed", "ExecutionFailed"]
_NESTED = "( $f := function($n) { $n = 0 ? 0 : 1 + $f($n - 1) }; $f($states.input.depth) )"
_TAIL = (
    "( $g := function($n, $acc) { $n = 0 ? $acc : $g($n - 1, $acc + 1) }; "
    "$g($states.input.depth, 0) )"
)


def _undo_unless_gone(undo, gone_code: str):
    """A cleanup that runs ``undo``; only ``gone_code`` means the resource was already deleted."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _await_gone(sfn, machines: list) -> None:
    """Poll until every deleted machine stops describing, so the role is removed only after."""
    # A STANDARD machine can read DELETING for minutes after DeleteStateMachine returns.
    deadline = time.monotonic() + 270.0
    pause = 2.0
    waiting = list(machines)
    while waiting:
        still = []
        for arn in waiting:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        waiting = still
        if not waiting:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(waiting)} state machine(s) still described 270 s after their delete"
            )
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _states_role(ctx, sfn):
    """A role Step Functions may assume, with no permissions, and the list of its machines.

    The role is deleted last, after every machine in the list has gone.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-recur-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    machines: list = []
    ctx.on_cleanup(lambda: _await_gone(sfn, machines))
    return arn, machines


def _machine(ctx, sfn, role: tuple, definition: dict) -> str:
    """A STANDARD machine for ``definition``, retried while the new role propagates."""
    role_arn, machines = role
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-recur-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A just-created role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 12))
            continue
        machines.append(arn)
        ctx.on_cleanup(_undo_unless_gone(
            lambda a=arn: sfn.delete_state_machine(stateMachineArn=a), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("state machine was never created")


def _settle(ctx, sfn, machine_arn: str, payload: dict):
    """Start one execution, poll it to a terminal status, and return it with its event types."""
    execution = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
    left = ctx.time_left()
    give_up = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 45.0)))
    while True:
        desc = sfn.describe_execution(executionArn=execution["executionArn"])
        if desc["status"] != "RUNNING":
            break
        assert time.monotonic() < give_up, f"execution still RUNNING: {desc['status']!r}"
        time.sleep(1)
    kinds, token = [], None
    while True:
        page = sfn.get_execution_history(
            executionArn=execution["executionArn"], **({"nextToken": token} if token else {}))
        kinds += [event["type"] for event in page["events"]]
        token = page.get("nextToken")
        if not token:
            return desc, kinds


def _counter(expression: str) -> dict:
    """One Pass state that outputs ``{"count": <expression>}``."""
    return {
        "QueryLanguage": "JSONata",
        "StartAt": "Count",
        "States": {"Count": {
            "Type": "Pass", "Output": {"count": "{% " + expression + " %}"}, "End": True,
        }},
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A JSONata function recursing 100 deep through a non-tail call fails the execution with a
    States.QueryEvaluationError stack overflow, while the tail-recursive form returns 100.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    role = _states_role(ctx, sfn)
    nested_arn = _machine(ctx, sfn, role, _counter(_NESTED))
    tail_arn = _machine(ctx, sfn, role, _counter(_TAIL))

    shallow, _ = _settle(ctx, sfn, nested_arn, {"depth": 10})
    assert shallow["status"] == "SUCCEEDED", (
        f"non-tail recursion 10 deep ended {shallow['status']!r}: cause={shallow.get('cause')!r}"
    )
    assert json.loads(shallow["output"]) == {"count": 10}, (
        f"non-tail recursion 10 deep gave {shallow.get('output')!r}, expected count 10"
    )

    tail, tail_kinds = _settle(ctx, sfn, tail_arn, {"depth": 100})
    assert tail["status"] == "SUCCEEDED", (
        f"tail recursion 100 deep ended {tail['status']!r}: cause={tail.get('cause')!r}"
    )
    assert json.loads(tail["output"]) == {"count": 100}, (
        f"tail recursion 100 deep gave {tail.get('output')!r}, expected count 100"
    )
    assert tail_kinds == _PASSED, f"the tail-recursive execution's history was {tail_kinds!r}"

    deep, deep_kinds = _settle(ctx, sfn, nested_arn, {"depth": 100})
    assert deep["status"] == "FAILED", (
        f"non-tail recursion 100 deep must fail, it ended {deep['status']!r} "
        f"with output {deep.get('output')!r}"
    )
    want = (
        "States.QueryEvaluationError",
        "An error occurred while executing the state 'Count' (entered at the event id #2). "
        f"The JSONata expression '{_NESTED}' specified for the field 'Output/count' threw an "
        "error during evaluation: Stack overflow error: Check for non-terminating recursive "
        "function. Consider rewriting as tail-recursive",
    )
    got = (deep.get("error"), deep.get("cause"))
    assert got == want, f"the deep non-tail recursion failed with {got!r}, expected {want!r}"
    assert deep.get("output") is None, f"the failed execution carried {deep.get('output')!r}"
    assert deep_kinds == _EVAL_FAILED, (
        f"the overflowing execution's history was {deep_kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
