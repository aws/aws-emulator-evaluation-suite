"""intrinsic-json-merge-non-object-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-merge-non-object-argument-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _states(sfn, execution_arn: str) -> tuple[list, list]:
    """The names of the states the execution entered and exited, from its full history."""
    entered, exited = [], []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        for event in page["events"]:
            if "stateEnteredEventDetails" in event:
                entered.append(event["stateEnteredEventDetails"]["name"])
            if "stateExitedEventDetails" in event:
                exited.append(event["stateExitedEventDetails"]["name"])
    return entered, exited


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonMerge fails the execution with States.Runtime when an argument is an array or a
    JSON-looking string, and the next state is never entered; an empty object merges.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx), {
        "StartAt": "Merge",
        "States": {
            "Merge": {
                "Type": "Pass",
                "Parameters": {"merged.$": "States.JsonMerge($.left, $.right, false)"},
                "Next": "After",
            },
            "After": {"Type": "Pass", "End": True},
        },
    })

    control = _execute(ctx, sfn, machine, {"left": {}, "right": {"colour": "teal", "n": 2}})
    assert control["status"] == "SUCCEEDED", (
        f"merging an empty object ended {control['status']!r}: "
        f"error={control.get('error')!r} cause={control.get('cause')!r}"
    )
    assert json.loads(control["output"]) == {"merged": {"colour": "teal", "n": 2}}, (
        f"merging {{}} with an object gave {control['output']!r}"
    )
    entered, _ = _states(sfn, control["executionArn"])
    assert entered == ["Merge", "After"], f"the control entered {entered!r}"

    for label, payload in (
        ("an array first argument", {"left": [1, 2], "right": {"colour": "teal"}}),
        ("a JSON string second argument", {"left": {"n": 1}, "right": "{\"colour\": \"teal\"}"}),
    ):
        bad = _execute(ctx, sfn, machine, payload)
        assert bad["status"] == "FAILED", (
            f"JsonMerge with {label} ended {bad['status']!r}, output={bad.get('output')!r}"
        )
        assert bad.get("error") == "States.Runtime", (
            f"JsonMerge with {label} failed with error={bad.get('error')!r} "
            f"cause={bad.get('cause')!r}, expected 'States.Runtime'"
        )
        # The cause is a service-worded summary; only the intrinsic it names is graded.
        assert "States.JsonMerge" in (bad.get("cause") or ""), (
            f"JsonMerge with {label}: the cause {bad.get('cause')!r} does not name States.JsonMerge"
        )
        assert bad.get("output") is None, f"JsonMerge with {label} produced {bad.get('output')!r}"
        entered, exited = _states(sfn, bad["executionArn"])
        assert entered == ["Merge"] and exited == [], (
            f"JsonMerge with {label}: entered={entered!r} exited={exited!r}, "
            f"expected only Merge entered and nothing exited"
        )
    _retire(ctx, sfn, machine)


def _role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-merge-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create a STANDARD machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-merge-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("CreateStateMachine never accepted the role")


def _retire(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone, so the role it uses outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    budget = max(30.0, _time_left(ctx) - 45.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} {budget:.0f} s after its delete")
        time.sleep(2)


def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution to a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop(sfn, arn), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _stop(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
