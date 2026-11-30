"""catch-lambda-unknown-result-path-then-spent-task-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "catch-lambda-unknown-result-path-then-spent-task-token-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_CAUGHT = "Lambda.Unknown"
_CASE_TWIN = "lambda.unknown"
_CAUSE = json.dumps({"errorMessage": "handler crashed", "trace": ["frame-1", "frame-2"]})


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup that raises on every failure but a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap: float, floor: float = 15.0) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfncatch-")
    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    })
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=doc,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete ``arn`` and wait until a describe no longer finds it."""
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
            raise AssertionError(f"state machine still present {budget_s:.0f}s after deletion")
        time.sleep(2.0)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfncatch-")
    wait = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A just-created role is refused until its trust policy propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 10.0)
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, _bounded(ctx, 90.0)))
        return arn
    raise AssertionError("unreachable")


def _task(poller, activity_arn: str) -> str:
    got = poller.get_activity_task(activityArn=activity_arn, workerName="catch-worker")
    assert got.get("taskToken"), f"no activity task arrived within the long poll: {got!r}"
    return got["taskToken"]


def _terminal(sfn, exec_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not terminal within {budget_s:.0f}s")
        time.sleep(1.0)


def _event_types(sfn, exec_arn: str) -> list[str]:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Catch naming Lambda.Unknown, matched case-sensitively, merges {Error, Cause} into the
    state input at its ResultPath; the failed task's token is then spent, and a success sent on
    it is refused without changing the caught execution's output.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75, retries={"max_attempts": 2}))
    role_arn = _role(ctx)
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfncatch-act-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    machine = _machine(ctx, sfn, role_arn, {
        "StartAt": "Invoke",
        "States": {
            "Invoke": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 240,
                "Catch": [{"ErrorEquals": [_CAUGHT], "ResultPath": "$.failure", "Next": "Recovered"}],
                "End": True,
            },
            "Recovered": {"Type": "Pass", "End": True},
        },
    })

    order = {"orderId": "ord-7731", "lines": [1, 2]}
    caught_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(order))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=caught_arn),
                             "ExecutionDoesNotExist"))
    token = _task(poller, activity_arn)
    sfn.send_task_failure(taskToken=token, error=_CAUGHT, cause=_CAUSE)
    caught = _terminal(sfn, caught_arn, _bounded(ctx, 120.0))
    expected = {**order, "failure": {"Error": _CAUGHT, "Cause": _CAUSE}}
    assert caught["status"] == "SUCCEEDED", (
        f"a {_CAUGHT} failure the Catch names must route to Recovered; got {caught['status']!r} "
        f"error={caught.get('error')!r}"
    )
    assert json.loads(caught["output"]) == expected, (
        f"the catcher must keep the input and add the error output at $.failure; expected "
        f"{expected!r}, got {caught.get('output')!r}"
    )

    # The failed attempt's token is spent: a late success on it is refused.
    code, message = _refusal(
        lambda: sfn.send_task_success(taskToken=token, output=json.dumps({"late": 1}))
    )
    assert code == "TaskTimedOut", f"a success on a spent token must be TaskTimedOut; got {code!r}"
    assert message.startswith("Task Timed Out: '") and message.endswith(f"{activity_arn}'"), (
        f"the refusal must name the activity whose task is gone; got {message!r}"
    )
    after = sfn.describe_execution(executionArn=caught_arn)
    assert (after["status"], json.loads(after["output"])) == ("SUCCEEDED", expected), (
        f"the refused success must not alter the execution; got {after['status']!r} "
        f"{after.get('output')!r}"
    )
    types = _event_types(sfn, caught_arn)
    assert "ActivitySucceeded" not in types and types.count("ActivityFailed") == 1, (
        f"history must hold one ActivityFailed and no ActivitySucceeded; got {types!r}"
    )

    # Neighbour: error names are case-sensitive, so the lower-case twin is not caught.
    twin_arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(order))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.stop_execution(executionArn=twin_arn),
                             "ExecutionDoesNotExist"))
    sfn.send_task_failure(taskToken=_task(poller, activity_arn), error=_CASE_TWIN, cause=_CAUSE)
    twin = _terminal(sfn, twin_arn, _bounded(ctx, 120.0))
    assert (twin["status"], twin.get("error"), twin.get("cause")) == ("FAILED", _CASE_TWIN, _CAUSE), (
        f"an error differing from the catcher's name only in case must fail the execution; got "
        f"{twin['status']!r} {twin.get('error')!r} {twin.get('cause')!r}"
    )
    _drop_machine(sfn, machine, _bounded(ctx, 240.0, floor=60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
