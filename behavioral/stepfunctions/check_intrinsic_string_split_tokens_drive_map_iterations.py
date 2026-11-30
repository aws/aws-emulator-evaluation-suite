"""intrinsic-string-split-tokens-drive-map-iterations."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-string-split-tokens-drive-map-iterations"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_MARK = [{"key": "sim2real", "value": "intrinsic-split-map"}]


def _wait_budget(ctx, floor_s: float = 20.0) -> float:
    """Seconds a single poll may spend: what the runner leaves, less a teardown margin."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _guarded(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; Pass states call nothing, so it carries no policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-splitmap-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "intrinsic-split-map"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _shaped(ctx, arn: str, tail: str) -> None:
    """Assert a Step Functions ARN sits in this run's Region and account and ends in ``tail``."""
    pattern = rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tail)}"
    assert re.fullmatch(pattern, arn), f"ARN {arn!r} does not match {pattern!r}"


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine, retrying only while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-splitmap-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=_MARK,
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
        _shaped(ctx, arn, f"stateMachine:{name}")
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, document: dict) -> dict:
    """Start one execution and return DescribeExecution once it reaches a terminal status."""
    run_name = ctx.unique_name("sim2real-run-")
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=run_name, input=json.dumps(document),
    )["executionArn"]

    def stop_if_live(a=run_arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_guarded(stop_if_live, "ExecutionDoesNotExist"))
    _shaped(ctx, run_arn, f"execution:{machine_arn.rsplit(':', 1)[1]}:{run_name}")
    budget = _wait_budget(ctx)
    deadline = time.monotonic() + budget
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] in _DONE:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _event_log(sfn, run_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=run_arn)
    return [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.StringSplit turns "10,20,30" into the strings "10", "20" and "30", and a Map state
    over that array runs one iteration per token, in index order, with each token as its value.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "Comment": "split a list and fan out over its tokens",
        "StartAt": "Split",
        "States": {
            "Split": {"Type": "Pass",
                      "Parameters": {"tokens.$": "States.StringSplit($.line, $.sep)"},
                      "Next": "Each"},
            "Each": {
                "Type": "Map",
                "ItemsPath": "$.tokens",
                "ItemSelector": {"slot.$": "$$.Map.Item.Index", "token.$": "$$.Map.Item.Value"},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Echo",
                    "States": {"Echo": {"Type": "Pass", "End": True}},
                },
                "ResultPath": "$.items",
                "End": True,
            },
        },
    }
    machine_arn = _machine(ctx, sfn, definition, _execution_role(ctx))

    done = _execute(ctx, sfn, machine_arn, {"line": "10,20,30", "sep": ","})
    assert done["status"] == "SUCCEEDED", (
        f"the split and map should succeed, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert out["tokens"] == ["10", "20", "30"], (
        f"StringSplit should return the string tokens ['10', '20', '30'], got {out['tokens']!r}"
    )
    want = [{"slot": 0, "token": "10"}, {"slot": 1, "token": "20"}, {"slot": 2, "token": "30"}]
    assert out["items"] == want, f"Map results should be {want!r}, got {out['items']!r}"

    events = _event_log(sfn, done["executionArn"])
    began = sorted(e["mapIterationStartedEventDetails"]["index"] for e in events
                   if e["type"] == "MapIterationStarted")
    finished = sorted(e["mapIterationSucceededEventDetails"]["index"] for e in events
                      if e["type"] == "MapIterationSucceeded")
    assert (began, finished) == ([0, 1, 2], [0, 1, 2]), (
        f"history should start and finish one iteration per token, got started={began!r} "
        f"succeeded={finished!r}"
    )
    sized = [e["mapStateStartedEventDetails"]["length"] for e in events
             if e["type"] == "MapStateStarted"]
    assert sized == [3], f"the Map state should start over 3 items, history gave {sized!r}"
    # Deleting here, inside the check's own budget, keeps the role alive until the machine is gone.
    _drop_machine(sfn, machine_arn, _wait_budget(ctx))

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
