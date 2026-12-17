"""intrinsic-array-unique-wrong-arity-in-result-and-item-selectors-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-unique-wrong-arity-in-result-and-item-selectors-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_PAIR = "States.ArrayUnique($[0].values, $[0].values)"
_SINGLE = "States.ArrayUnique($[0].values)"
_EMPTY = "States.ArrayUnique()"
_ITEM = "States.ArrayUnique($$.Map.Item.Value)"
_TRUST_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_TERMINAL = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})


def _ignoring(fn, *absent):
    """A teardown for ``fn`` that lets through only the resource's not-found codes."""

    def teardown() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return teardown


def _wait_cap(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 25.0))


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-auq-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST_DOC,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete, then poll until the machine reads DELETING or is gone; the role is removed after."""
    _ignoring(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + _wait_cap(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine reads {status!r} after it was deleted")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, states: dict, start: str) -> str:
    name = ctx.unique_name("sim2real-sfn-auq-")
    body = json.dumps({"StartAt": start, "States": states})
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            # Step Functions may refuse a role IAM created a moment ago.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(ctx, sfn, a))
        return arn
    raise AssertionError("state machine was never created")


def _parallel(selector: str) -> dict:
    """'Fan' runs one Pass branch, then its ResultSelector applies ``selector`` to the branch list."""
    return {
        "Fan": {"Type": "Parallel",
                "Branches": [{"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}],
                "ResultSelector": {"distinct.$": selector}, "Next": "Close"},
        "Close": {"Type": "Pass", "End": True},
    }


def _map(selector: str) -> dict:
    """'Each' builds every iteration's input with ItemSelector ``selector``."""
    return {
        "Each": {"Type": "Map", "ItemsPath": "$.rows",
                 "ItemSelector": {"distinct.$": selector},
                 "ItemProcessor": {"ProcessorConfig": {"Mode": "INLINE"}, "StartAt": "Echo",
                                   "States": {"Echo": {"Type": "Pass", "End": True}}},
                 "Next": "Close"},
        "Close": {"Type": "Pass", "End": True},
    }


def _halt(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _complete(ctx, sfn, machine: str, document: dict) -> dict:
    arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("auq-"),
                              input=json.dumps(document))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _halt(sfn, a))
    deadline = time.monotonic() + _wait_cap(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after its wait")
        time.sleep(1)


def _event_types(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event["type"] for page in pages for event in page["events"]]


def _assert_runtime_failure(desc: dict, state: str, expr: str) -> None:
    label = f"{expr} in '{state}'"
    assert desc["status"] == "FAILED", (
        f"{label}: expected FAILED, got {desc['status']!r} output={desc.get('output')!r}")
    assert desc.get("error") == "States.Runtime", (
        f"{label}: expected error 'States.Runtime', got {desc.get('error')!r}")
    cause = (f"An error occurred while executing the state '{state}' (entered at the event id #2). "
             f"There was an error while evaluating the intrinsic function: {expr}. "
             "Invalid arguments in States.ArrayUnique")
    assert desc.get("cause") == cause, f"{label}: expected cause {cause!r}, got {desc.get('cause')!r}"
    assert desc.get("output") is None, f"{label}: failed execution has output {desc.get('output')!r}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayUnique given two arguments in a Parallel ResultSelector, or none in a Map
    ItemSelector, fails the execution with States.Runtime in that state; one argument dedupes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _role(ctx)
    payload = {"values": [3, 3, "x", "x", 3], "rows": [[7, 7, 8], ["b", "b"]]}

    fan_ok = _complete(ctx, sfn, _machine(ctx, sfn, role_arn, _parallel(_SINGLE), "Fan"), payload)
    assert fan_ok["status"] == "SUCCEEDED", (
        f"{_SINGLE} in ResultSelector must succeed, got {fan_ok['status']!r} "
        f"cause={fan_ok.get('cause')!r}")
    assert json.loads(fan_ok["output"]) == {"distinct": [3, "x"]}, (
        f"ResultSelector must keep one of each value in first-seen order, got {fan_ok['output']!r}")

    fan_bad = _complete(ctx, sfn, _machine(ctx, sfn, role_arn, _parallel(_PAIR), "Fan"), payload)
    _assert_runtime_failure(fan_bad, "Fan", _PAIR)
    fan_events = _event_types(sfn, fan_bad["executionArn"])
    assert "ParallelStateSucceeded" in fan_events, (
        f"the branch itself must finish before its ResultSelector runs, got {fan_events!r}")
    assert "ParallelStateExited" not in fan_events and fan_events.count("PassStateEntered") == 1, (
        f"'Fan' must not exit and 'Close' must not be entered, got {fan_events!r}")

    each_ok = _complete(ctx, sfn, _machine(ctx, sfn, role_arn, _map(_ITEM), "Each"), payload)
    assert each_ok["status"] == "SUCCEEDED", (
        f"{_ITEM} in ItemSelector must succeed, got {each_ok['status']!r} "
        f"cause={each_ok.get('cause')!r}")
    assert json.loads(each_ok["output"]) == [{"distinct": [7, 8]}, {"distinct": ["b"]}], (
        f"each iteration must receive its row deduplicated, got {each_ok['output']!r}")

    each_bad = _complete(ctx, sfn, _machine(ctx, sfn, role_arn, _map(_EMPTY), "Each"), payload)
    _assert_runtime_failure(each_bad, "Each", _EMPTY)
    each_events = _event_types(sfn, each_bad["executionArn"])
    assert "MapIterationStarted" not in each_events and "PassStateEntered" not in each_events, (
        f"no iteration may start once ItemSelector fails, got {each_events!r}")
    assert each_events.count("ExecutionFailed") == 1, f"history was {each_events!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
