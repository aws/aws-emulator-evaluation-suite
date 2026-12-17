"""worker-reported-parameter-path-failure-matched-by-retry-then-completes."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "worker-reported-parameter-path-failure-matched-by-retry-then-completes"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAMED = "States.ParameterPathFailure"
_UNNAMED = "States.ResultPathMatchFailure"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _swallow_absent(undo, *absent: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _seconds(ctx, cap: float) -> float:
    """A wait bound no longer than ``cap`` and inside what the runner still allows."""
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 45.0))


def _until_gone(read, absent: str, budget_s: float) -> None:
    """Call ``read`` until it raises ``absent``; raise if the resource outlasts ``budget_s``."""
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == absent:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"resource still readable {budget_s:.0f}s after its delete")


def _remove_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait for it to disappear, so its role outlives it."""
    _swallow_absent(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                    "StateMachineDoesNotExist")()
    _until_gone(lambda: sfn.describe_state_machine(stateMachineArn=arn),
                "StateMachineDoesNotExist", budget_s)


def _ended(sfn, arn: str, budget_s: float) -> dict:
    stop = time.monotonic() + budget_s
    while True:
        view = sfn.describe_execution(executionArn=arn)
        if view["status"] != "RUNNING":
            return view
        if time.monotonic() > stop:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(1)


def _next_task(poller, activity: str, budget_s: float) -> dict:
    """The next task the activity hands out; a long poll can come back empty, so poll again."""
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        got = poller.get_activity_task(activityArn=activity, workerName="path-worker")
        if got.get("taskToken"):
            return got
    raise AssertionError(f"the activity handed out no task within {budget_s:.0f}s")


def _events(sfn, arn: str) -> list:
    out: list = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        out.extend(page["events"])
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task Retry naming States.ParameterPathFailure reschedules a Task whose worker reports it,
    and the second attempt's result is the output; an error the Retry does not name ends the run.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    label = [{"key": "sim2real", "value": CHECK}]

    role_name = ctx.unique_name("sim2real-sfn-ppf-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_absent(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-ppf-"),
                                   tags=label)["activityArn"]
    ctx.on_cleanup(_swallow_absent(lambda: sfn.delete_activity(activityArn=activity),
                                   "ActivityDoesNotExist"))

    definition = json.dumps({
        "StartAt": "Resolve",
        "States": {"Resolve": {
            "Type": "Task", "Resource": activity, "TimeoutSeconds": 200,
            "Retry": [{"ErrorEquals": [_NAMED], "IntervalSeconds": 1, "MaxAttempts": 1,
                       "BackoffRate": 1.0}],
            "End": True,
        }},
    })
    machine_name = ctx.unique_name("sim2real-sfn-ppf-")
    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(name=machine_name, definition=definition,
                                               roleArn=role_arn, tags=label)["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role becomes assumable by the service a few seconds after it is created.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda m=machine: _remove_machine(sfn, m, 50.0))

    def launch(doc: dict) -> str:
        arn = sfn.start_execution(stateMachineArn=machine, name=ctx.unique_name("ppf-"),
                                  input=json.dumps(doc))["executionArn"]
        ctx.on_cleanup(_swallow_absent(lambda a=arn: sfn.stop_execution(executionArn=a),
                                       "ExecutionDoesNotExist"))
        return arn

    retried = launch({"order": "r-1"})
    first = _next_task(poller, activity, _seconds(ctx, 120.0))
    sfn.send_task_failure(taskToken=first["taskToken"], error=_NAMED,
                          cause="field $.sku was not in the input")
    second = _next_task(poller, activity, _seconds(ctx, 120.0))
    assert json.loads(second["input"]) == {"order": "r-1"}, (
        f"the retried attempt received {second['input']!r}, expected the original state input"
    )
    assert second["taskToken"] != first["taskToken"], "the retry reused the failed attempt's token"
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps({"resolved": "r-1"}))
    done = _ended(sfn, retried, _seconds(ctx, 120.0))
    assert done["status"] == "SUCCEEDED", (
        f"a retried {_NAMED} ended {done['status']!r} with {done.get('error')!r} "
        f"{done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == {"resolved": "r-1"}, (
        f"execution output was {done.get('output')!r}, expected the second attempt's result"
    )
    history = _events(sfn, retried)
    failures = [(e["activityFailedEventDetails"].get("error"),
                 e["activityFailedEventDetails"].get("cause"))
                for e in history if e["type"] == "ActivityFailed"]
    assert failures == [(_NAMED, "field $.sku was not in the input")], (
        f"failed attempts recorded in history: {failures!r}"
    )
    schedules = [e for e in history if e["type"] == "ActivityScheduled"]
    assert len(schedules) == 2, f"activity scheduled {len(schedules)} time(s), expected 2"

    unretried = launch({"order": "r-2"})
    only = _next_task(poller, activity, _seconds(ctx, 120.0))
    sfn.send_task_failure(taskToken=only["taskToken"], error=_UNNAMED, cause="no $.total")
    ended = _ended(sfn, unretried, _seconds(ctx, 120.0))
    got = (ended["status"], ended.get("error"), ended.get("cause"))
    assert got == ("FAILED", _UNNAMED, "no $.total"), (
        f"an error the Retry does not name ended the execution as {got!r}"
    )
    schedules = [e for e in _events(sfn, unretried) if e["type"] == "ActivityScheduled"]
    assert len(schedules) == 1, (
        f"an error the Retry does not name was rescheduled: {len(schedules)} schedule(s)"
    )
    _remove_machine(sfn, machine, _seconds(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
