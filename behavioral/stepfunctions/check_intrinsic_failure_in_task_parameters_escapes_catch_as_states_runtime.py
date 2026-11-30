"""intrinsic-failure-in-task-parameters-escapes-catch-as-states-runtime."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-failure-in-task-parameters-escapes-catch-as-states-runtime"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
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


def _drop_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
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
            raise AssertionError(f"state machine still present {budget_s:.0f}s after delete")
        time.sleep(2)


def _machine(sfn, ctx, role_arn: str, definition: dict) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-intr-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _drop_machine(sfn, a, 40.0),
                                 "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _settle(sfn, ctx, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [ev for page in pages for ev in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An intrinsic that fails while a Task builds its Parameters fails the execution with
    States.Runtime: neither a Catch naming States.IntrinsicFailure nor States.ALL takes it, and no
    activity work is scheduled; the same Task with a parseable argument hands its worker the result.
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-intr-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-intr-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Parse",
        "States": {
            "Parse": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 60,
                "Parameters": {"doc.$": "States.StringToJson($.raw)"},
                "Catch": [
                    {"ErrorEquals": ["States.IntrinsicFailure"], "ResultPath": "$.named",
                     "Next": "NamedCatcher"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.wild",
                     "Next": "WildcardCatcher"},
                ],
                "End": True,
            },
            "NamedCatcher": {"Type": "Pass", "End": True},
            "WildcardCatcher": {"Type": "Pass", "End": True},
        },
    }
    machine = _machine(sfn, ctx, role_arn, definition)

    # Legal neighbour: a parseable string reaches the worker as the parsed object.
    good = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps({"raw": '{"count": 41}'})
    )["executionArn"]
    token, task_input = None, None
    for _ in range(3):
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="parse-worker")
        if task.get("taskToken"):
            token, task_input = task["taskToken"], json.loads(task["input"])
            break
    assert token, "the parseable execution never scheduled its activity task"
    assert task_input == {"doc": {"count": 41}}, (
        f"the worker should receive the parsed document, got {task_input!r}"
    )
    sfn.send_task_success(
        taskToken=token, output=json.dumps({"next": task_input["doc"]["count"] + 1})
    )
    done = _settle(sfn, ctx, good)
    assert done["status"] == "SUCCEEDED", (
        f"the parseable execution ended {done['status']!r}: {done.get('error')!r}"
    )
    assert json.loads(done["output"]) == {"next": 42}, (
        f"the worker's result should be the execution output, got {done.get('output')!r}"
    )

    # The subject: an unparseable string fails the intrinsic before any work is scheduled.
    bad = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps({"raw": '{"count": '})
    )["executionArn"]
    failed = _settle(sfn, ctx, bad)
    assert failed["status"] == "FAILED", (
        f"a failing intrinsic should fail the execution, it ended {failed['status']!r} "
        f"with output {failed.get('output')!r}"
    )
    assert failed.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {failed.get('error')!r}"
    )
    assert "output" not in failed, f"a failed execution has no output, got {failed['output']!r}"

    events = _history(sfn, bad)
    entered = [ev["stateEnteredEventDetails"]["name"] for ev in events
               if ev["type"].endswith("StateEntered")]
    assert entered == ["Parse"], (
        f"only the Task state should be entered, no catcher; entered {entered!r}"
    )
    scheduled = [ev["type"] for ev in events if ev["type"] == "ActivityScheduled"]
    assert scheduled == [], f"no activity work may be scheduled, history holds {scheduled!r}"
    ended = [ev["executionFailedEventDetails"]["error"] for ev in events
             if ev["type"] == "ExecutionFailed"]
    assert ended == ["States.Runtime"], f"ExecutionFailed should name States.Runtime, got {ended!r}"

    _drop_machine(sfn, machine, max(30.0, min(240.0, _time_left(ctx) - 60.0)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
