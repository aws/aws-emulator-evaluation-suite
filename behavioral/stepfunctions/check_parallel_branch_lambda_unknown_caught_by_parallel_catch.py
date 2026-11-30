"""parallel-branch-lambda-unknown-caught-by-parallel-catch."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-lambda-unknown-caught-by-parallel-catch"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_UNKNOWN = "Lambda.Unknown"
_CASE_NEIGHBOUR = "Lambda.unknown"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _delete_quietly_if_gone(undo, *gone: str):
    """Cleanup returning only on the not-found codes in ``gone``; any other error propagates."""

    def inner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return inner


def _role_for_states(ctx) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-par-")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(policy),
                          Tags=[{"Key": "sim2real", "Value": "parallel-catch"}])["Role"]["Arn"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _execute(ctx, sfn, machine: str, body: dict) -> tuple[dict, list]:
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(stop)
    limit = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > limit:
            raise AssertionError("execution never reached a terminal status")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, [e for page in pages for e in page["events"]]


def _states_visited(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if e["type"].endswith("StateEntered")]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Lambda.Unknown raised in one Parallel branch fails the Parallel and its Catch naming that
    error handles it with the error and cause; error names match case-sensitively, so the
    Catch naming Lambda.Unknown does not handle Lambda.unknown and the execution fails.
    """
    sfn = ctx.client("stepfunctions")
    role = _role_for_states(ctx)
    definition = {
        "StartAt": "FanOut",
        "States": {
            "FanOut": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Quiet", "States": {"Quiet": {"Type": "Pass", "End": True}}},
                    {"StartAt": "Raise", "States": {"Raise": {
                        "Type": "Fail", "ErrorPath": "$.raise", "CausePath": "$.why"}}},
                ],
                "Catch": [
                    {"ErrorEquals": ["Lambda.ServiceException"], "Next": "WrongCatcher"},
                    {"ErrorEquals": [_UNKNOWN], "ResultPath": "$.caught", "Next": "Handled"},
                ],
                "Next": "Joined",
            },
            "Joined": {"Type": "Pass", "End": True},
            "Handled": {"Type": "Pass", "End": True},
            "WrongCatcher": {"Type": "Fail", "Error": "WrongCatcher"},
        },
    }
    name = ctx.unique_name("sim2real-sm-par-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role,
                tags=[{"key": "sim2real", "value": "parallel-catch"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist"))

    body = {"raise": _UNKNOWN, "why": "function process exited before completing"}
    desc, events = _execute(ctx, sfn, machine, body)
    assert desc["status"] == "SUCCEEDED", (
        f"a caught {_UNKNOWN} ended the execution {desc['status']!r} error={desc.get('error')!r}"
    )
    out = json.loads(desc["output"])
    assert out["caught"] == {"Error": _UNKNOWN, "Cause": body["why"]}, f"caught {out['caught']!r}"
    assert out["raise"] == _UNKNOWN, f"the Catch ResultPath replaced the state input: {out!r}"
    visited = _states_visited(events)
    assert "Handled" in visited and "Joined" not in visited and "WrongCatcher" not in visited, (
        f"{_UNKNOWN} routed through {visited!r}"
    )
    assert any(e["type"] == "ParallelStateFailed" for e in events), (
        f"history records no failed Parallel: {sorted({e['type'] for e in events})!r}"
    )

    body = {"raise": _CASE_NEIGHBOUR, "why": "lower-case name"}
    desc, events = _execute(ctx, sfn, machine, body)
    assert (desc["status"], desc.get("error"), desc.get("cause")) == (
        "FAILED", _CASE_NEIGHBOUR, "lower-case name"
    ), f"{_CASE_NEIGHBOUR} ended {desc['status']!r} {desc.get('error')!r}"
    visited = _states_visited(events)
    assert "Handled" not in visited and "WrongCatcher" not in visited, (
        f"{_CASE_NEIGHBOUR} was caught: {visited!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
