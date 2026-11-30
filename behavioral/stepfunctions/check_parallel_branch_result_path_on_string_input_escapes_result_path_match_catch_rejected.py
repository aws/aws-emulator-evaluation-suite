"""parallel-branch-result-path-on-string-input-escapes-result-path-match-catch-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-result-path-on-string-input-escapes-result-path-match-catch-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_MARK = [{"key": "sim2real", "value": "parallel-result-path"}]


def _definition(activity_arn: str) -> dict:
    """A Parallel whose one branch runs an activity Task that writes its result at $.stamp."""
    stamp = {"Type": "Task", "Resource": activity_arn, "TimeoutSeconds": 60,
             "ResultPath": "$.stamp", "End": True}
    return {
        "StartAt": "Fan",
        "TimeoutSeconds": 180,
        "States": {
            "Fan": {
                "Type": "Parallel",
                "InputPath": "$.payload",
                "Branches": [{"StartAt": "Stamp", "States": {"Stamp": stamp}}],
                "Catch": [{"ErrorEquals": ["States.ResultPathMatchFailure"],
                           "ResultPath": "$.failure", "Next": "Recovered"}],
                "Next": "Merged",
            },
            "Recovered": {"Type": "Pass", "End": True},
            "Merged": {"Type": "Pass", "End": True},
        },
    }


def _left(ctx, floor_s: float = 30.0) -> float:
    """Seconds a wait may use: the runner's remaining budget less a teardown margin, floored."""
    remaining = ctx.time_left()
    return max(floor_s, (remaining if remaining is not None else 240.0) - 45.0)


def _unless_missing(undo, *codes: str):
    """Call ``undo``; a not-found answer among ``codes`` means it is already gone."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _remove_machine(sfn, arn: str, window_s: float) -> None:
    """Delete the machine and wait until reads stop finding it, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + window_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable {window_s:.0f} s after its delete")
        time.sleep(2)


def _stop_live(sfn, arn: str) -> None:
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn, error="Cleanup", cause="check teardown")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _run_to_end(ctx, sfn, worker, activity_arn: str, machine: str, payload) -> tuple:
    """Run one execution, answering its branch task with {"seen": true}, to a terminal status.

    Returns the final description, the task inputs the worker saw and the history events.
    """
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"payload": payload}))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_live(sfn, a))
    seen = []
    deadline = time.monotonic() + _left(ctx)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            break
        assert time.monotonic() < deadline, f"execution never left RUNNING; tasks {seen!r}"
        if seen:
            time.sleep(1)
            continue
        task = worker.get_activity_task(activityArn=activity_arn, workerName="branch-probe")
        if task.get("taskToken"):
            seen.append(json.loads(task["input"]))
            worker.send_task_success(taskToken=task["taskToken"], output=json.dumps({"seen": True}))
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return desc, seen, [e for page in pages for e in page["events"]]


def _entered(events: list) -> list:
    return [e["stateEnteredEventDetails"]["name"] for e in events
            if "stateEnteredEventDetails" in e]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A branch Task whose ResultPath cannot be applied to its string input fails the execution
    with States.ReferencePathConflict, which a Parallel Catch naming States.ResultPathMatchFailure
    does not handle; the same machine given an object input merges the branch result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-rp-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
                               Tags=[{"Key": "sim2real", "Value": "parallel-result-path"}],
                               )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))

    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-rp-act-"),
                                       tags=_MARK)["activityArn"]
    ctx.on_cleanup(_unless_missing(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                                   "ActivityDoesNotExist"))

    name = ctx.unique_name("sim2real-sfn-rp-")
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(name=name, definition=json.dumps(_definition(activity_arn)),
                                               roleArn=role_arn, type="STANDARD",
                                               tags=_MARK)["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable at once; nothing reports when it becomes so.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=machine: _remove_machine(sfn, a, 20.0))

    # Legal neighbour: an object branch input takes the ResultPath and the branch succeeds.
    merged, tasks, merged_events = _run_to_end(ctx, sfn, worker, activity_arn, machine,
                                               {"k": "v"})
    assert merged["status"] == "SUCCEEDED", (
        f"object input ended {merged['status']!r} error={merged.get('error')!r}"
    )
    assert json.loads(merged["output"]) == [{"k": "v", "stamp": {"seen": True}}], (
        f"object input output {merged.get('output')!r}, expected the branch's merged result"
    )
    assert tasks == [{"k": "v"}], f"object input branch task inputs {tasks!r}"
    assert _entered(merged_events)[-1] == "Merged", (
        f"object input states entered {_entered(merged_events)!r}, expected to end in Merged"
    )

    # Broken: the branch Task runs, but its result cannot be placed at $.stamp of a string.
    failed, tasks, failed_events = _run_to_end(ctx, sfn, worker, activity_arn, machine, "plain")
    kinds = [e["type"] for e in failed_events]
    assert failed["status"] == "FAILED", (
        f"string input ended {failed['status']!r} output={failed.get('output')!r}, expected "
        f"FAILED; history {kinds!r}"
    )
    assert failed.get("error") == "States.ReferencePathConflict", (
        f"expected error 'States.ReferencePathConflict', got {failed.get('error')!r} "
        f"cause={failed.get('cause', '')[:300]!r}"
    )
    assert tasks == ["plain"] and "ActivitySucceeded" in kinds, (
        f"the branch task must run on the string input; tasks {tasks!r}, history {kinds!r}"
    )
    names = _entered(failed_events)
    assert "Recovered" not in names and "Merged" not in names, (
        f"string input states entered {names!r}; the Catch naming States.ResultPathMatchFailure "
        f"must not handle the error and Merged must not run"
    )
    assert "TaskStateExited" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"the branch Task must not exit and the history must end in ExecutionFailed: {kinds!r}"
    )

    # Deleting a machine finishes in the background; its role must outlive it.
    _remove_machine(sfn, machine, _left(ctx))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
