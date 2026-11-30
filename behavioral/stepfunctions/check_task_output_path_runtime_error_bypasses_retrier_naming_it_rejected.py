"""task-output-path-runtime-error-bypasses-retrier-naming-it-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-output-path-runtime-error-bypasses-retrier-naming-it-rejected"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_TAGS = [{"key": "sim2real", "value": "states-runtime-retrier"}]


def _wait_window(ctx, floor_s: float = 30.0) -> float:
    """Seconds a wait may take: what the runner leaves minus a teardown margin, never below floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 45.0)


def _gone(undo, *missing: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return call


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-rt-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": "states-runtime-retrier"}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str, window_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives it."""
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
            raise AssertionError(f"state machine still present {window_s:.0f} s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create a STANDARD machine; the new role's trust may take a few seconds to be honoured."""
    name = ctx.unique_name("sim2real-sfn-rt-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                           roleArn=role_arn, type="STANDARD",
                                           tags=_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, 40.0))
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    """Stop the execution if it is still running; one deleted with its machine is already gone."""
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn, error="Cleanup", cause="check teardown")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


def _brief_wait(sfn, exec_arn: str, window_s: float = 10.0) -> None:
    """Poll briefly after answering a task, so a finished execution is seen before a long poll."""
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        if sfn.describe_execution(executionArn=exec_arn)["status"] != "RUNNING":
            return
        time.sleep(1)


def _drive(ctx, sfn, worker, activity_arn: str, exec_arn: str, answers: list) -> list:
    """Serve activity tasks for one execution until it ends, answering with ``answers`` in turn.

    Returns the input of every task handed out; a task beyond the scripted answers fails the check.
    """
    seen = []
    deadline = time.monotonic() + _wait_window(ctx)
    while time.monotonic() < deadline:
        if sfn.describe_execution(executionArn=exec_arn)["status"] != "RUNNING":
            return seen
        task = worker.get_activity_task(activityArn=activity_arn, workerName="retrier-probe")
        token = task.get("taskToken")
        if not token:
            continue
        seen.append(json.loads(task["input"]))
        assert len(seen) <= len(answers), (
            f"the activity was handed {len(seen)} tasks, more than the {len(answers)} expected; "
            f"inputs {seen!r}"
        )
        worker.send_task_success(taskToken=token, output=json.dumps(answers[len(seen) - 1]))
        _brief_wait(sfn, exec_arn)
    raise AssertionError(f"execution still RUNNING when the wait ran out; tasks served {seen!r}")


def _final(ctx, sfn, exec_arn: str) -> dict:
    deadline = time.monotonic() + _wait_window(ctx, 20.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, "execution never left RUNNING"
        time.sleep(1)


def _history_types(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose OutputPath misses the worker's result fails with States.Runtime even under a
    retrier naming States.Runtime: the activity is handed one task and the execution fails, while
    a result carrying the path completes.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role_arn = _role(ctx, iam)
    act_name = ctx.unique_name("sim2real-sfn-rt-act-")
    activity_arn = sfn.create_activity(name=act_name, tags=_TAGS)["activityArn"]
    ctx.on_cleanup(_gone(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                        "ActivityDoesNotExist"))

    definition = {
        "StartAt": "Work",
        "TimeoutSeconds": 240,
        "States": {
            "Work": {
                "Type": "Task",
                "Resource": activity_arn,
                "TimeoutSeconds": 120,
                "OutputPath": "$.answer",
                "Retry": [{"ErrorEquals": ["States.Runtime"], "IntervalSeconds": 1,
                           "MaxAttempts": 2, "BackoffRate": 1.0}],
                "Next": "Done",
            },
            "Done": {"Type": "Succeed"},
        },
    }
    machine_arn = _machine(ctx, sfn, definition, role_arn)

    # Control: a result that carries the OutputPath field completes on the first task.
    good = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"job": "control"}))
    ctx.on_cleanup(lambda a=good["executionArn"]: _stop_if_running(sfn, a))
    served = _drive(ctx, sfn, worker, activity_arn, good["executionArn"], [{"answer": "kept"}])
    done = _final(ctx, sfn, good["executionArn"])
    assert done["status"] == "SUCCEEDED", (
        f"control execution ended {done['status']!r} error={done.get('error')!r}"
    )
    assert json.loads(done["output"]) == "kept", (
        f"control output {done.get('output')!r}, expected the OutputPath selection \"kept\""
    )
    assert served == [{"job": "control"}], f"control task inputs {served!r}"

    # Broken: the same machine, but the worker's result lacks the OutputPath field.
    bad = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps({"job": "missing"}))
    ctx.on_cleanup(lambda a=bad["executionArn"]: _stop_if_running(sfn, a))
    served = _drive(ctx, sfn, worker, activity_arn, bad["executionArn"],
                    [{"other": 1}, {"answer": "late"}, {"answer": "late"}])
    failed = _final(ctx, sfn, bad["executionArn"])
    assert failed["status"] == "FAILED", (
        f"execution with an unmatched OutputPath ended {failed['status']!r}, expected FAILED; "
        f"output={failed.get('output')!r}"
    )
    assert failed.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {failed.get('error')!r} cause={failed.get('cause')!r}"
    )
    assert served == [{"job": "missing"}], (
        f"the retrier naming States.Runtime must not hand out another task; tasks served {served!r}"
    )
    kinds = _history_types(sfn, bad["executionArn"])
    assert kinds.count("ActivityScheduled") == 1, (
        f"history scheduled the activity {kinds.count('ActivityScheduled')} times, expected 1: {kinds!r}"
    )
    assert "TaskStateExited" not in kinds and kinds[-1] == "ExecutionFailed", (
        f"the Task state must not exit and the history must end in ExecutionFailed: {kinds!r}"
    )

    # Deleting a machine finishes in the background; its role must outlive it.
    _drop_machine(sfn, machine_arn, _wait_window(ctx))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
