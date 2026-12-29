"""map-retry-naming-result-path-match-failure-reruns-the-map-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-retry-naming-result-path-match-failure-reruns-the-map-then-succeeds"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_DELETE_WAIT_S = 180.0



def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the listed not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _budget(ctx, cap: float) -> float:
    """A wait bound: ``cap`` seconds, trimmed to the runner's time left less a reserve."""
    left = ctx.time_left()
    left = 280.0 if left is None else left
    return max(5.0, min(cap, left - 30.0))


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfnerr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retire(sfn, arn: str) -> None:
    """Delete a state machine and wait until it is no longer described, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # A fixed bound: the runner's check budget may already be spent when cleanup runs.
    deadline = time.monotonic() + _DELETE_WAIT_S
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted state machine was still described when cleanup ended")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnerr-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role made moments ago is refused until Step Functions can assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_gone(lambda a=arn: _retire(sfn, a), "StateMachineDoesNotExist"))
    return arn


def _halt(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Teardown", cause="check finished")


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(_gone(lambda a=arn: _halt(sfn, a), "ExecutionDoesNotExist"))
    return arn


def _next_task(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll the activity until it hands out a task, bounded by the runner's budget."""
    deadline = time.monotonic() + _budget(ctx, 150.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="sim2real-worker")
        if task.get("taskToken"):
            return task
        if time.monotonic() > deadline:
            raise AssertionError("the activity handed out no task while the execution ran")


def _finish(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still RUNNING after {_budget(ctx, 120.0)!r}s")
        time.sleep(1)


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [event for page in pages for event in page["events"]]


_ERROR = "States.ResultPathMatchFailure"
_CAUSE = "the ledger row could not be placed"


def _definition(activity_arn: str, retry_on: str) -> dict:
    return {
        "StartAt": "EachRow",
        "States": {
            "EachRow": {
                "Type": "Map",
                "ItemsPath": "$.rows",
                "Iterator": {
                    "StartAt": "Book",
                    "States": {
                        "Book": {"Type": "Task", "Resource": activity_arn,
                                 "TimeoutSeconds": 180, "End": True},
                    },
                },
                "Retry": [{"ErrorEquals": [retry_on], "IntervalSeconds": 1, "MaxAttempts": 1,
                           "BackoffRate": 1.0}],
                "End": True,
            }
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map whose iteration worker reports States.ResultPathMatchFailure is re-run whole by the
    Map's retrier naming that error, and the rerun's result is the Map output; a Map retrier
    naming States.ParameterPathFailure leaves the same failure to end the execution.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfnerr-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_gone(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                         "ActivityDoesNotExist"))
    role_arn = _role(ctx, iam)
    matching = _machine(ctx, sfn, role_arn, _definition(activity_arn, _ERROR))
    sibling = _machine(ctx, sfn, role_arn, _definition(activity_arn, "States.ParameterPathFailure"))

    row = {"row": ctx.unique_name("row-")}
    arn = _start(ctx, sfn, matching, {"rows": [row]})
    first = _next_task(ctx, sfn, activity_arn)
    assert json.loads(first["input"]) == row, f"the iteration received {first['input']!r}, not {row!r}"
    sfn.send_task_failure(taskToken=first["taskToken"], error=_ERROR, cause=_CAUSE)
    rerun = _next_task(ctx, sfn, activity_arn)
    assert rerun["taskToken"] != first["taskToken"], "the rerun handed out the failed attempt's token"
    assert json.loads(rerun["input"]) == row, (
        f"the rerun iteration received {rerun['input']!r}, expected the same item {row!r}"
    )
    booked = {"booked": row["row"]}
    sfn.send_task_success(taskToken=rerun["taskToken"], output=json.dumps(booked))
    desc = _finish(ctx, sfn, arn)
    assert desc["status"] == "SUCCEEDED", (
        f"after the Map was retried the execution ended {desc['status']!r} "
        f"with error {desc.get('error')!r}"
    )
    assert json.loads(desc["output"]) == [booked], (
        f"the Map output was {desc.get('output')!r}, expected only the rerun's result {[booked]!r}"
    )
    events = _history(sfn, arn)
    scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
    failures = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert len(scheduled) == 2, f"expected one failed and one rerun iteration, saw {len(scheduled)}"
    assert failures == [{"error": _ERROR, "cause": _CAUSE}], f"ActivityFailed details were {failures!r}"

    # The legal neighbour: a Map retrier naming a sibling error does not take this one.
    row2 = {"row": ctx.unique_name("row-")}
    arn2 = _start(ctx, sfn, sibling, {"rows": [row2]})
    only = _next_task(ctx, sfn, activity_arn)
    sfn.send_task_failure(taskToken=only["taskToken"], error=_ERROR, cause=_CAUSE)
    desc2 = _finish(ctx, sfn, arn2)
    ended = (desc2["status"], desc2.get("error"), desc2.get("cause"))
    assert ended == ("FAILED", _ERROR, _CAUSE), (
        f"a Map retrier naming another error must leave {_ERROR} to fail the execution; got {ended!r}"
    )
    scheduled2 = [e for e in _history(sfn, arn2) if e["type"] == "ActivityScheduled"]
    assert len(scheduled2) == 1, f"the unmatched Map failure was re-run: {len(scheduled2)} attempts"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
