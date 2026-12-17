"""map-catch-named-states-no-choice-matched-takes-iteration-worker-report."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-catch-named-states-no-choice-matched-takes-iteration-worker-report"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_NAMED = "States.NoChoiceMatched"
_UNPREFIXED = "NoChoiceMatched"
_REASON = "no sorting lane accepts crate"
_ACTIVITY_SHAPE = r"arn:aws[a-z-]*:states:[a-z0-9-]+:\d{12}:activity:[A-Za-z0-9_-]+"


def _wait_allowance(ctx, reserve_s: float, minimum_s: float) -> float:
    """Seconds a wait may use: the runner's time left minus ``reserve_s``, at least ``minimum_s``."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    return max(minimum_s, left - reserve_s)


def _undo_unless_gone(action, *gone_codes: str):
    """A cleanup running ``action``; it returns quietly only on the named not-found codes."""

    def step() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return step


def _abort_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _remove_machine(ctx, sfn, machine_arn: str) -> None:
    """Delete the machine, then read until it is DELETING or gone before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=machine_arn)
    stop_at = time.monotonic() + min(60.0, _wait_allowance(ctx, 5.0, 10.0))
    while True:
        try:
            # Its executions have all ended, so a DELETING machine no longer uses the role.
            if sfn.describe_state_machine(stateMachineArn=machine_arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError("state machine neither DELETING nor gone after its delete")
        time.sleep(2)


def _next_task(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll the activity until an iteration's task is handed to this worker."""
    stop_at = time.monotonic() + _wait_allowance(ctx, 60.0, 20.0)
    while True:
        task = sfn.get_activity_task(activityArn=activity_arn, workerName="crate-sorter")
        if task.get("taskToken"):
            return task
        if time.monotonic() > stop_at:
            raise AssertionError("the Map iteration never handed its activity task to a worker")


def _terminal(ctx, sfn, execution_arn: str) -> dict:
    stop_at = time.monotonic() + _wait_allowance(ctx, 30.0, 15.0)
    while True:
        status = sfn.describe_execution(executionArn=execution_arn)
        if status["status"] != "RUNNING":
            return status
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still {status['status']!r} when its wait ran out")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event for page in pages for event in page["events"]]


def _passes(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events if e["type"] == "PassStateEntered"]


def _start(ctx, sfn, machine_arn: str, crates: list) -> str:
    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"crates": crates})
    )["executionArn"]
    ctx.on_cleanup(_undo_unless_gone(lambda a=execution_arn: _abort_if_running(sfn, a),
                                     "ExecutionDoesNotExist"))
    return execution_arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline Map's catcher naming States.NoChoiceMatched takes an iteration's worker failure
    under that name, records it at its ResultPath and runs no later item; the unprefixed name does not.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-mapnc-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-mapnc-act-"), tags=[{"key": "sim2real", "value": CHECK}],
    )["activityArn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: sfn.delete_activity(activityArn=activity_arn),
                                     "ActivityDoesNotExist"))
    assert re.fullmatch(_ACTIVITY_SHAPE, activity_arn), (
        f"CreateActivity returned an ARN of unexpected shape: {activity_arn!r}"
    )

    definition = {
        "StartAt": "SortCrates",
        "States": {
            "SortCrates": {
                "Type": "Map",
                "ItemsPath": "$.crates",
                # One iteration at a time, so a failed item leaves the later ones unstarted.
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Sort",
                    "States": {
                        "Sort": {"Type": "Task", "Resource": activity_arn,
                                 "TimeoutSeconds": 200, "End": True},
                    },
                },
                "Catch": [
                    {"ErrorEquals": [_NAMED], "ResultPath": "$.lane", "Next": "Rerouted"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.other", "Next": "Elsewhere"},
                ],
                "Next": "Sorted",
            },
            "Sorted": {"Type": "Pass", "End": True},
            "Rerouted": {"Type": "Pass", "End": True},
            "Elsewhere": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = None
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-mapnc-sm-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a just-created role until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo_unless_gone(lambda: _remove_machine(ctx, sfn, machine_arn),
                                     "StateMachineDoesNotExist"))

    # Control: every iteration's worker succeeds, and the Map returns the results in item order.
    crates = [ctx.unique_name("c-"), ctx.unique_name("c-")]
    execution_arn = _start(ctx, sfn, machine_arn, crates)
    for crate in crates:
        task = _next_task(ctx, sfn, activity_arn)
        assert json.loads(task["input"]) == crate, (
            f"the iteration handed the worker {task['input']!r}, expected crate {crate!r}"
        )
        sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"lane": crate}))
    final = _terminal(ctx, sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the control execution ended {final['status']!r}"
    assert json.loads(final["output"]) == [{"lane": c} for c in crates], (
        f"the control Map returned {final.get('output')!r}, expected one result per crate in order"
    )
    assert _passes(_history(sfn, execution_arn)) == ["Sorted"], "the control must enter only Sorted"

    for error, path, state in ((_NAMED, "lane", "Rerouted"), (_UNPREFIXED, "other", "Elsewhere")):
        crates = [ctx.unique_name("c-"), ctx.unique_name("c-")]
        execution_arn = _start(ctx, sfn, machine_arn, crates)
        task = _next_task(ctx, sfn, activity_arn)
        assert json.loads(task["input"]) == crates[0], (
            f"the first iteration handed the worker {task['input']!r}, expected {crates[0]!r}"
        )
        cause = f"{_REASON} {crates[0]}"
        sfn.send_task_failure(taskToken=task["taskToken"], error=error, cause=cause)
        final = _terminal(ctx, sfn, execution_arn)
        assert final["status"] == "SUCCEEDED", (
            f"a Map whose catcher takes {error!r} must succeed; it ended {final['status']!r} "
            f"with error {final.get('error')!r}"
        )
        assert json.loads(final["output"]) == {"crates": crates, path: {"Error": error, "Cause": cause}}, (
            f"{error!r} must be written at ${path} beside the Map's input; got {final['output']!r}"
        )
        events = _history(sfn, execution_arn)
        assert _passes(events) == [state], (
            f"after an iteration reported {error!r} the execution entered {_passes(events)!r}, "
            f"expected only {state}"
        )
        scheduled = [e for e in events if e["type"] == "ActivityScheduled"]
        assert len(scheduled) == 1, (
            f"the failed first item must stop the Map before the second runs; "
            f"{len(scheduled)} activity tasks were scheduled"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
