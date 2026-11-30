"""task-retry-states-all-reruns-failed-attempt-then-succeeds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-retry-states-all-reruns-failed-attempt-then-succeeds"
GROUP = "error_handling"
SERVICES = ["stepfunctions", "iam"]

_ERROR = "Gateway.Busy"
_CAUSE = "upstream answered 503 on the first try"
_CHARGE = {"chargeId": "ch-5021", "cents": 1299}
_RECEIPT = {"settled": True, "chargeId": "ch-5021"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _execution_role(ctx, iam) -> str:
    """A role Step Functions may assume; an activity Task needs no permissions of its own."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    name = ctx.unique_name("sim2real-sfn-rty-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine_and_wait(ctx, sfn, arn: str) -> None:
    """Delete, then wait until the machine has left ACTIVE so its role outlives its use."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _bounded(ctx, 40.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still {status!r} after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sfn-rty-sm-")
    # A role made moments ago may not be assumable yet: CreateStateMachine answers AccessDenied.
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_machine_and_wait(ctx, sfn, arn),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _await_end(ctx, sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry naming States.ALL reschedules a Task whose first attempt reports an error; the second
    attempt gets the same input, its success ends the execution and its output is the result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-rty-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    role_arn = _execution_role(ctx, iam)
    definition = {
        "StartAt": "Charge",
        "States": {
            "Charge": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 120,
                "Retry": [{"ErrorEquals": ["States.ALL"], "IntervalSeconds": 1,
                           "MaxAttempts": 2, "BackoffRate": 1.0}],
                "End": True,
            },
        },
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)
    execution = sfn.start_execution(stateMachineArn=machine,
                                    input=json.dumps(_CHARGE))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, execution), "ExecutionDoesNotExist"))

    first = worker.get_activity_task(activityArn=activity, workerName="sim2real-charger")
    assert first.get("taskToken"), f"no first attempt was handed to the worker: {first!r}"
    sfn.send_task_failure(taskToken=first["taskToken"], error=_ERROR, cause=_CAUSE)

    second = worker.get_activity_task(activityArn=activity, workerName="sim2real-charger")
    assert second.get("taskToken"), (
        f"a States.ALL retrier must hand the task out again after the failure: {second!r}"
    )
    assert second["taskToken"] != first["taskToken"], "the retry must carry a fresh task token"
    assert json.loads(second["input"]) == _CHARGE, (
        f"the retried attempt must receive the original input; got {second['input']!r}"
    )
    sfn.send_task_success(taskToken=second["taskToken"], output=json.dumps(_RECEIPT))

    done = _await_end(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"the retried task succeeded, so the execution must too; got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    assert json.loads(done["output"]) == _RECEIPT, (
        f"the execution output must be the retried attempt's output; got {done['output']!r}"
    )

    events = sfn.get_execution_history(executionArn=execution, maxResults=200)["events"]
    kinds = [e["type"] for e in events if e["type"].startswith("Activity")]
    assert kinds == ["ActivityScheduled", "ActivityStarted", "ActivityFailed",
                     "ActivityScheduled", "ActivityStarted", "ActivitySucceeded"], (
        f"history must show one failed attempt followed by one successful retry: {kinds!r}"
    )
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert failed == [{"error": _ERROR, "cause": _CAUSE}], f"failed attempt details: {failed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
