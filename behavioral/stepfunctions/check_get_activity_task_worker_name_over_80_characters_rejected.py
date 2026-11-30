"""get-activity-task-worker-name-over-80-characters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-activity-task-worker-name-over-80-characters-rejected"
GROUP = "activities"
SERVICES = ["stepfunctions"]

_WORKER_NAME_MAX = 80
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _machine_deleting(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone, so no run can start."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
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
            raise AssertionError(f"the state machine was still {status!r} 30 s after its delete")
        time.sleep(2)


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _create_machine(sfn, **request) -> str:
    """CreateStateMachine, retried while the service cannot yet assume a role made moments ago."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(**request)["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(sfn, arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING 90 s after its task completed")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetActivityTask refuses an 81-character workerName before polling, while an 80-character
    worker claims the task, completes the execution and is the name its history records.
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    marker = [{"key": "sim2real", "value": CHECK}]

    activity_arn = sfn.create_activity(name=ctx.unique_name("sim2real-wkname-act-"),
                                       tags=marker)["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))

    role_name = ctx.unique_name("sim2real-wkname-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    definition = {
        "StartAt": "Work",
        "States": {"Work": {"Type": "Task", "Resource": activity_arn,
                            "TimeoutSeconds": 180, "End": True}},
    }
    machine_arn = _create_machine(sfn, name=ctx.unique_name("sim2real-wkname-sm-"),
                                  definition=json.dumps(definition), roleArn=role_arn, tags=marker)
    ctx.on_cleanup(lambda: _machine_deleting(sfn, machine_arn))

    nonce = uuid.uuid4().hex
    too_long = ("refused-" + nonce).ljust(_WORKER_NAME_MAX + 1, "r")
    at_limit = ("worker-" + nonce).ljust(_WORKER_NAME_MAX, "w")

    # Refused before any task is pending: a target that accepted it would long-poll and return.
    code, message = _refusal(lambda: poller.get_activity_task(activityArn=activity_arn,
                                                              workerName=too_long))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'workerName' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_WORKER_NAME_MAX}",
    ), f"an 81-character workerName was refused with {code!r} / {message!r}"

    execution_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                        input=json.dumps({"job": nonce}))["executionArn"]
    ctx.on_cleanup(lambda: _stop_if_running(sfn, execution_arn))

    task = poller.get_activity_task(activityArn=activity_arn, workerName=at_limit)
    assert task.get("taskToken"), f"an 80-character worker received no task: {sorted(task)!r}"
    assert json.loads(task["input"]) == {"job": nonce}, (
        f"the claimed task carried input {task['input']!r}, not the execution's input"
    )
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"done": nonce}))

    final = _settled(sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the execution ended {final['status']!r}"
    assert json.loads(final["output"]) == {"done": nonce}, (
        f"the execution output was {final.get('output')!r}, not the worker's result"
    )

    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=execution_arn) for e in page["events"]]
    started = [e["activityStartedEventDetails"].get("workerName") for e in events
               if e["type"] == "ActivityStarted"]
    assert started == [at_limit], (
        f"ActivityStarted recorded worker names of lengths {[len(w or '') for w in started]!r}, "
        f"expected one of length {_WORKER_NAME_MAX}"
    )
    assert not any(too_long in json.dumps(e, default=str) for e in events), (
        "the refused workerName appears in the execution history"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
