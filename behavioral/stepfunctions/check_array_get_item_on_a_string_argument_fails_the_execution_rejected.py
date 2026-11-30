"""array-get-item-on-a-string-argument-fails-the-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-get-item-on-a-string-argument-fails-the-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_INTRINSIC = "States.ArrayGetItem($.shelf, 1)"

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 20.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine_role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arrget-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(sfn, arn: str, budget_s: float = 45.0) -> None:
    """Delete the machine and poll until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine not DELETING {budget_s:.0f}s after delete")
        time.sleep(2.0)


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-arrget-sm-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * (attempt + 1), 8.0))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine_and_wait(sfn, a))
        return arn
    raise AssertionError(f"CreateStateMachine refused the new role after 10 attempts: {last!r}")


def _finish(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("arrget-run-"),
        input=json.dumps(payload),
    )["executionArn"]
    budget = _wait_budget(ctx, 90.0)
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget:.0f}s")
        time.sleep(1.0)


def _history(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [event for page in pages for event in page["events"]]


def _entered(events: list, state: str) -> list:
    return [e for e in events if e["type"] == "PassStateEntered"
            and e["stateEnteredEventDetails"]["name"] == state]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayGetItem whose first argument resolves to a string rather than an array fails
    the execution with States.Runtime before the next state runs; an array input succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _machine_role(ctx)
    definition = {
        "StartAt": "Pick",
        "States": {
            "Pick": {"Type": "Pass", "Parameters": {"picked.$": _INTRINSIC}, "Next": "Mark"},
            "Mark": {"Type": "Pass", "Result": "reached", "ResultPath": "$.mark", "End": True},
        },
    }
    machine_arn = _create_machine(ctx, sfn, definition, role_arn)

    # Legal neighbour: the same index into an array of the same three values.
    good = _finish(ctx, sfn, machine_arn, {"shelf": ["red", "green", "blue"]})
    assert good["status"] == "SUCCEEDED", (
        f"ArrayGetItem over an array ended {good['status']!r}: error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"picked": "green", "mark": "reached"}, (
        f"ArrayGetItem(array, 1) output was {good['output']!r}"
    )

    bad = _finish(ctx, sfn, machine_arn, {"shelf": "red,green,blue"})
    assert bad["status"] == "FAILED", (
        f"ArrayGetItem over a string ended {bad['status']!r}, output={bad.get('output')!r}"
    )
    events = _history(sfn, bad["executionArn"])
    picks = _entered(events, "Pick")
    assert len(picks) == 1, f"expected one entry into Pick, history {[e['type'] for e in events]!r}"
    expected_cause = (
        f"An error occurred while executing the state 'Pick' (entered at the event id "
        f"#{picks[0]['id']}). There was an error while evaluating the intrinsic function: "
        f"{_INTRINSIC}. Invalid arguments in States.ArrayGetItem"
    )
    assert (bad.get("error"), bad.get("cause")) == ("States.Runtime", expected_cause), (
        f"got error {bad.get('error')!r} cause {bad.get('cause')!r}, expected "
        f"('States.Runtime', {expected_cause!r})"
    )
    assert _entered(events, "Mark") == [], "the state after the failed intrinsic was entered"
    assert bad.get("output") is None, f"the failed execution has output {bad.get('output')!r}"
    failed = [e for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1 and failed[0]["executionFailedEventDetails"]["error"] == "States.Runtime", (
        f"history must end in one ExecutionFailed with States.Runtime, got {failed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
