"""task-catch-states-all-records-worker-error-at-nested-result-path."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-catch-states-all-records-worker-error-at-nested-result-path"
GROUP = "error_handling"
SERVICES = ["stepfunctions", "iam"]

_ERROR = "Ledger.Locked"
_CAUSE = "the ledger period is closed for posting"
_POSTING = {"entryId": "je-88", "handling": {"attempt": 1}}
_POSTED = {"posted": True, "journal": "je-88"}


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
    name = ctx.unique_name("sim2real-sfn-all-role-")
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
    name = ctx.unique_name("sim2real-sfn-all-sm-")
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
    """A Task Catch naming States.ALL catches a worker-reported error and writes its Error and Cause
    under an existing object at a nested ResultPath; a task that succeeds never reaches the catcher.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-all-act-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    role_arn = _execution_role(ctx, iam)
    definition = {
        "StartAt": "Post",
        "States": {
            "Post": {
                "Type": "Task",
                "Resource": activity,
                "TimeoutSeconds": 120,
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.handling.fault",
                           "Next": "Park"}],
                "End": True,
            },
            "Park": {"Type": "Pass", "Result": "parked", "ResultPath": "$.handling.state",
                     "End": True},
        },
    }
    machine = _create_machine(ctx, sfn, role_arn, definition)

    def execute(answer) -> tuple[str, dict]:
        arn = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps(_POSTING))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        task = worker.get_activity_task(activityArn=activity, workerName="sim2real-poster")
        assert task.get("taskToken"), f"no task was handed to the worker: {task!r}"
        assert json.loads(task["input"]) == _POSTING, f"worker received {task['input']!r}"
        answer(task["taskToken"])
        return arn, _await_end(ctx, sfn, arn)

    failed_arn, failed = execute(
        lambda token: sfn.send_task_failure(taskToken=token, error=_ERROR, cause=_CAUSE))
    assert failed["status"] == "SUCCEEDED", (
        f"States.ALL must catch the worker's error so the execution succeeds; got "
        f"{failed['status']!r} error={failed.get('error')!r} cause={failed.get('cause')!r}"
    )
    caught = json.loads(failed["output"])
    expected = {
        "entryId": "je-88",
        "handling": {"attempt": 1, "fault": {"Error": _ERROR, "Cause": _CAUSE}, "state": "parked"},
    }
    assert caught == expected, (
        f"the error output must be merged into $.handling beside its existing key; expected "
        f"{expected!r}, got {caught!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"]
               for e in sfn.get_execution_history(executionArn=failed_arn,
                                                  maxResults=200)["events"]
               if e["type"] == "PassStateEntered"]
    assert entered == ["Park"], f"the catcher's Next must be entered once: {entered!r}"

    _, passed = execute(
        lambda token: sfn.send_task_success(taskToken=token, output=json.dumps(_POSTED)))
    assert passed["status"] == "SUCCEEDED", f"the control run ended {passed['status']!r}"
    assert json.loads(passed["output"]) == _POSTED, (
        f"a task that succeeds must end the execution with the worker's output, never the "
        f"catcher's; got {passed['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
