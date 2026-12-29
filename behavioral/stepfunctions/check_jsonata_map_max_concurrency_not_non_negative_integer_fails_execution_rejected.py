"""jsonata-map-max-concurrency-not-non-negative-integer-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-map-max-concurrency-not-non-negative-integer-fails-execution-rejected"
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
_EVAL_FAILED = [
    "ExecutionStarted", "MapStateEntered", "EvaluationFailed", "MapStateFailed", "ExecutionFailed",
]
_LIMIT = "$states.input.limit"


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
    name = ctx.unique_name("sim2real-sfn-fan-role-")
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
                name=ctx.unique_name("sim2real-sfn-fan-"), definition=json.dumps(definition),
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A JSONata Map MaxConcurrency must yield a non-negative integer: a string, a negative and
    a fractional number each fail the execution with States.QueryEvaluationError before any item.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    """
    sfn = ctx.client("stepfunctions")
    role = _states_role(ctx, sfn)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Fan",
        "States": {"Fan": {
            "Type": "Map",
            "Items": [1, 2, 3],
            "MaxConcurrency": "{% " + _LIMIT + " %}",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Echo",
                "States": {"Echo": {"Type": "Pass", "End": True}},
            },
            "End": True,
        }},
    }
    machine_arn = _machine(ctx, sfn, role, definition)

    ran, ran_kinds = _settle(ctx, sfn, machine_arn, {"limit": 2})
    assert ran["status"] == "SUCCEEDED", (
        f"MaxConcurrency 2 ended {ran['status']!r}: cause={ran.get('cause')!r}"
    )
    assert json.loads(ran["output"]) == [1, 2, 3], f"the Map output {ran.get('output')!r}"
    assert ran_kinds.count("MapIterationSucceeded") == 3, (
        f"MaxConcurrency 2 over three items gave the history {ran_kinds!r}"
    )

    prefix = "An error occurred while executing the state 'Fan' (entered at the event id #2). "
    refusals = [
        ("two", prefix + f"The JSONata expression '{_LIMIT}' specified for the field "
         "'MaxConcurrency' returned an unexpected result type. Expected 'number', but was "
         "'string' for value: \"two\""),
        (-1, prefix + "MaxConcurrency cannot be negative but was: -1"),
        (1.5, prefix + "The MaxConcurrency field cannot be parsed as an integer: 1.5"),
    ]
    for limit, cause in refusals:
        bad, bad_kinds = _settle(ctx, sfn, machine_arn, {"limit": limit})
        assert bad["status"] == "FAILED", (
            f"MaxConcurrency {limit!r} must fail the execution, it ended {bad['status']!r}"
        )
        got = (bad.get("error"), bad.get("cause"))
        assert got == ("States.QueryEvaluationError", cause), (
            f"MaxConcurrency {limit!r} failed with {got!r}, expected {cause!r}"
        )
        assert bad.get("output") is None, f"the failed execution carried {bad.get('output')!r}"
        assert bad_kinds == _EVAL_FAILED, (
            f"MaxConcurrency {limit!r} gave the history {bad_kinds!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
