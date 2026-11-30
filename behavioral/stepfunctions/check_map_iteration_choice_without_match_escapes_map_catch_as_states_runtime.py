"""map-iteration-choice-without-match-escapes-map-catch-as-states-runtime."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-iteration-choice-without-match-escapes-map-catch-as-states-runtime"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_TRUST_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_DEFINITION = {
    "StartAt": "PerColour",
    "States": {
        "PerColour": {
            "Type": "Map",
            "ItemsPath": "$.colours",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "INLINE"},
                "StartAt": "Pick",
                "States": {
                    "Pick": {
                        "Type": "Choice",
                        "Choices": [
                            {"Variable": "$.c", "StringEquals": "red", "Next": "Warm"},
                            {"Variable": "$.c", "StringEquals": "blue", "Next": "Cool"},
                        ],
                    },
                    "Warm": {"Type": "Pass", "Result": "warm", "End": True},
                    "Cool": {"Type": "Pass", "Result": "cool", "End": True},
                },
            },
            "ResultPath": "$.tones",
            "Catch": [
                {"ErrorEquals": ["States.NoChoiceMatched"], "ResultPath": "$.unmatched",
                 "Next": "NoMatchHandler"},
                {"ErrorEquals": ["States.ALL"], "ResultPath": "$.any", "Next": "AnyHandler"},
            ],
            "End": True,
        },
        "NoMatchHandler": {"Type": "Pass", "End": True},
        "AnyHandler": {"Type": "Pass", "End": True},
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and read it until it is gone, before its role is removed."""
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
            raise AssertionError(f"state machine still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _run_to_end(sfn, ctx, machine: str, payload: dict) -> tuple[str, dict]:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An inline Map iteration whose Choice matches no rule and has no Default fails the whole
    execution with States.Runtime, past the Map's Catch for States.NoChoiceMatched and States.ALL;
    the same Map over items every rule covers returns each item's branch result in order.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-mapc-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-mapc-"), roleArn=role_arn,
                definition=json.dumps(_DEFINITION), tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The role can take a few seconds to become assumable by states.amazonaws.com.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: _remove_machine(sfn, machine, 40.0), "StateMachineDoesNotExist"))

    covered = {"colours": [{"c": "blue"}, {"c": "red"}, {"c": "blue"}]}
    _, ok = _run_to_end(sfn, ctx, machine, covered)
    assert ok["status"] == "SUCCEEDED", (
        f"items every rule matches should succeed, got {ok['status']!r} error={ok.get('error')!r}"
    )
    assert json.loads(ok["output"]) == {**covered, "tones": ["cool", "warm", "cool"]}, (
        f"each item's branch result should land at $.tones in item order, got {ok['output']!r}"
    )

    uncovered = {"colours": [{"c": "red"}, {"c": "green"}]}
    arn, bad = _run_to_end(sfn, ctx, machine, uncovered)
    assert bad["status"] == "FAILED", (
        f"an unmatched Choice in an iteration should fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {bad.get('error')!r}"
    )

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    events = [ev for page in pages for ev in page["events"]]
    top_level = {ev["stateEnteredEventDetails"]["name"] for ev in events
                 if ev["type"] == "PassStateEntered"}
    assert not top_level & {"NoMatchHandler", "AnyHandler"}, (
        f"no catcher state may run, history entered {sorted(top_level)!r}"
    )
    entered = [(ev["type"], ev["stateEnteredEventDetails"]["name"],
                json.loads(ev["stateEnteredEventDetails"].get("input") or "null"))
               for ev in events if "stateEnteredEventDetails" in ev]
    green = {"c": "green"}
    assert ("ChoiceStateEntered", "Pick", green) in entered, (
        f"the green item's iteration should enter Choice 'Pick', history entered {entered!r}"
    )
    after_green = [name for kind, name, inp in entered if inp == green and kind != "ChoiceStateEntered"]
    assert after_green == [], (
        f"no state may follow 'Pick' for the green item, history entered {after_green!r}"
    )
    assert not any(name == "Cool" for _, name, _ in entered), (
        f"no item is blue, so 'Cool' may not run, history entered {entered!r}"
    )
    caught = [ev["type"] for ev in events if ev["type"] == "MapStateSucceeded"]
    assert caught == [], f"the Map state must not succeed, history holds {caught!r}"
    ended = [ev["executionFailedEventDetails"]["error"] for ev in events
             if ev["type"] == "ExecutionFailed"]
    assert ended == ["States.Runtime"], f"ExecutionFailed should name States.Runtime, got {ended!r}"

    _remove_machine(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 60.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
