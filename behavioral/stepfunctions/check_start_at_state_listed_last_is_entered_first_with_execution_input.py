"""start-at-state-listed-last-is-entered-first-with-execution-input."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-at-state-listed-last-is-entered-first-with-execution-input"
GROUP = "execution-input"
SERVICES = ["stepfunctions"]

_ENTRY = "Entry"
_FINISH = "Finish"
_MARK = "entry-ran"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> str:
    # The start state is deliberately written after the terminal state it leads to.
    states = {
        _FINISH: {"Type": "Succeed"},
        _ENTRY: {"Type": "Pass", "Result": _MARK, "ResultPath": "$.entered", "Next": _FINISH},
    }
    return json.dumps({"StartAt": _ENTRY, "States": states})


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the state machine and wait until it no longer describes, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    # A deleted machine can stay DELETING for minutes; only a running execution still uses
    # the role, so DELETING with none running is as gone as not-found.
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")
            if not running["executions"]:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine is {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable by the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _settle(ctx, sfn, execution_arn: str) -> dict:
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when the wait ran out")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list[dict]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    events = [e for page in pages for e in page["events"]]
    return sorted(events, key=lambda e: e["id"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The state named by StartAt runs first and receives the execution input unchanged,
    whatever its position in the States object; the run order follows the transitions.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-statemachines.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-behav-sfnstart-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-behav-sfnstart-")
    machine_arn = _create_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda a=machine_arn: _delete_machine(sfn, a, 120.0))
    arn_head = rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(rf"{arn_head}:stateMachine:{re.escape(machine_name)}", machine_arn), (
        f"CreateStateMachine returned stateMachineArn {machine_arn!r}"
    )

    token = ctx.unique_name("payload-")
    sent = {"token": token, "order": [3, 1, 2], "nested": {"none": None, "ratio": 1.5, "on": False}}
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(sent)
    )["executionArn"]
    assert re.fullmatch(
        rf"{arn_head}:execution:{re.escape(machine_name)}:[^:]+", execution_arn
    ), f"StartExecution returned executionArn {execution_arn!r}"

    final = _settle(ctx, sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the execution ended {final['status']!r}"
    assert json.loads(final["input"]) == sent, (
        f"DescribeExecution input {final['input']!r} differs from the input sent {sent!r}"
    )
    expected_out = dict(sent, entered=_MARK)
    assert json.loads(final["output"]) == expected_out, (
        f"execution output {final['output']!r}, expected {expected_out!r}"
    )

    events = _history(sfn, execution_arn)
    started = [e for e in events if e["type"] == "ExecutionStarted"]
    assert len(started) == 1, f"history holds {len(started)} ExecutionStarted events"
    assert json.loads(started[0]["executionStartedEventDetails"]["input"]) == sent, (
        f"ExecutionStarted input {started[0]['executionStartedEventDetails']['input']!r} "
        f"differs from {sent!r}"
    )

    entered = [e for e in events if e["type"].endswith("StateEntered")]
    names = [e["stateEnteredEventDetails"]["name"] for e in entered]
    assert names == [_ENTRY, _FINISH], (
        f"states were entered in the order {names!r}, expected {[_ENTRY, _FINISH]!r}"
    )
    first_input = json.loads(entered[0]["stateEnteredEventDetails"]["input"])
    assert first_input == sent, (
        f"the StartAt state {_ENTRY!r} was entered with {first_input!r}, not the execution input"
    )
    assert entered[0]["id"] > started[0]["id"], (
        f"the first state entered (event {entered[0]['id']}) precedes ExecutionStarted "
        f"(event {started[0]['id']})"
    )
    second_input = json.loads(entered[1]["stateEnteredEventDetails"]["input"])
    assert second_input == expected_out, (
        f"{_FINISH!r} was entered with {second_input!r}, expected the output of {_ENTRY!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
