"""timeout-seconds-path-above-its-maximum-is-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "timeout-seconds-path-above-its-maximum-is-rejected"
GROUP = "task-timing"
SERVICES = ["stepfunctions"]

#: The largest value a TimeoutSecondsPath may resolve to.
_MAX_TIMEOUT_S = 99999999
_STATE = "Dispatch"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx) -> str:
    """A role Step Functions may assume; activity tasks need no execution-role permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-tsrange-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-tsrange-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _start(ctx, sfn, machine_arn: str, payload: dict) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps(payload))["executionArn"]

    def stop_if_running():
        if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=exec_arn)

    ctx.on_cleanup(_teardown(stop_if_running, "ExecutionDoesNotExist"))
    return exec_arn


def _finish(ctx, sfn, exec_arn: str) -> tuple[dict, list]:
    """Poll the execution to a terminal status; return it with its full history."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 30)
    while True:
        described = sfn.describe_execution(executionArn=exec_arn)
        if described["status"] != "RUNNING":
            break
        assert time.monotonic() < deadline, f"execution still RUNNING: {described!r}"
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return described, events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TimeoutSecondsPath resolving to 99999999 schedules the activity with that timeout, while
    one past it fails the execution States.Runtime with the range in its cause before scheduling."""
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-tsrange-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    definition = {
        "TimeoutSeconds": 180,
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Task", "Resource": activity,
                            "TimeoutSecondsPath": "$.budget", "End": True}},
    }
    machine = _create_machine(ctx, sfn, definition, role_arn)

    # Control at the maximum: the task is scheduled with that timeout and a worker completes it.
    control = _start(ctx, sfn, machine, {"budget": _MAX_TIMEOUT_S})
    task = None
    for _ in range(3):
        task = worker.get_activity_task(activityArn=activity,
                                        workerName=ctx.unique_name("sim2real-worker-"))
        if task.get("taskToken"):
            break
    assert task and task.get("taskToken"), "the activity handed out no task at the maximum timeout"
    assert json.loads(task["input"]) == {"budget": _MAX_TIMEOUT_S}, (
        f"the worker received input {task['input']!r}"
    )
    sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"shipped": True}))
    done, control_events = _finish(ctx, sfn, control)
    assert done["status"] == "SUCCEEDED", f"control execution at the maximum ended {done!r}"
    assert json.loads(done["output"]) == {"shipped": True}, f"control output {done['output']!r}"
    scheduled = [e["activityScheduledEventDetails"] for e in control_events
                 if e["type"] == "ActivityScheduled"]
    assert [s.get("timeoutInSeconds") for s in scheduled] == [_MAX_TIMEOUT_S], (
        f"ActivityScheduled details at the maximum were {scheduled!r}"
    )

    # One past the maximum: refused at runtime, before anything is scheduled.
    over = _MAX_TIMEOUT_S + 1
    rejected = _start(ctx, sfn, machine, {"budget": over})
    final, events = _finish(ctx, sfn, rejected)
    assert final["status"] == "FAILED", f"a timeout of {over} must fail, ended {final!r}"
    assert final.get("error") == "States.Runtime", (
        f"expected error 'States.Runtime', got {final.get('error')!r}"
    )
    expected_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The value referenced by TimeoutSecondsPath must be an integer between 0 and "
        f"{_MAX_TIMEOUT_S} but was {over}"
    )
    assert final.get("cause") == expected_cause, f"unexpected cause {final.get('cause')!r}"
    types = [e["type"] for e in events]
    assert types == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
        f"nothing may be scheduled for an out-of-range timeout; history types: {types!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
