"""activity-timeout-path-below-zero-rejected-before-scheduling."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-timeout-path-below-zero-rejected-before-scheduling"
GROUP = "activity-task"
SERVICES = ["stepfunctions"]

_STATE = "AwaitWorker"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30))


def _states_role(ctx) -> str:
    """An execution role Step Functions may assume; an activity Task needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-actlow-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _stop_then_delete(sfn, machine: str) -> None:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine,
                                                           statusFilter="RUNNING")
    for page in pages:
        for item in page["executions"]:
            sfn.stop_execution(executionArn=item["executionArn"])
    sfn.delete_state_machine(stateMachineArn=machine)


def _await_machines_gone(sfn, machines: list) -> None:
    """Hold the role teardown until every deleted machine reads not-found."""
    limit = time.monotonic() + 240
    for machine in machines:
        while True:
            try:
                status = sfn.describe_state_machine(stateMachineArn=machine)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    break
                raise
            if time.monotonic() > limit:
                raise AssertionError(f"state machine still {status!r} after its delete")
            time.sleep(2)


def _create_machine(ctx, sfn, machines: list, definition: dict, role_arn: str) -> str:
    """CreateStateMachine, retried while a new role is not yet assumable by Step Functions."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-actlow-"), definition=json.dumps(definition),
                roleArn=role_arn, tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException" and attempt < 9:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_then_delete(sfn, a),
                                 "StateMachineDoesNotExist"))
        machines.append(arn)
        return arn
    raise AssertionError("CreateStateMachine never accepted the new role")


def _history(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [event for page in pages for event in page["events"]]


def _finished(ctx, sfn, execution: str) -> dict:
    limit = _deadline(ctx, 120)
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"execution never left RUNNING: {desc['status']!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An activity Task whose TimeoutSecondsPath resolves to 0 is scheduled and times out once a
    worker takes it; -1 fails the execution States.Runtime naming the range before scheduling.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-task.html
    """
    sfn = ctx.client("stepfunctions")
    # GetActivityTask long-polls for up to 60 s.
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    activity = sfn.create_activity(name=ctx.unique_name("sim2real-sfn-actlow-"),
                                   tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity),
                             "ActivityDoesNotExist"))
    role_arn = _states_role(ctx)
    machines: list = []
    ctx.on_cleanup(lambda: _await_machines_gone(sfn, machines))
    machine = _create_machine(ctx, sfn, machines, {
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Task", "Resource": activity,
                            "TimeoutSecondsPath": "$.limit", "End": True}},
    }, role_arn)

    control_input = {"limit": 0, "job": ctx.unique_name("job-")}
    control = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps(control_input))["executionArn"]
    limit = _deadline(ctx, 150)
    task = {}
    while not task.get("taskToken"):
        task = worker.get_activity_task(activityArn=activity, workerName="sim2real-actlow")
        if not task.get("taskToken") and time.monotonic() > limit:
            raise AssertionError("no worker task was handed out for the 0 s timeout execution")
    assert json.loads(task["input"]) == control_input, (
        f"the worker received {task['input']!r}, expected the state input {control_input!r}")
    # A 0 s timeout expires once a worker has the task: the run ends without a reply.
    control_desc = _finished(ctx, sfn, control)
    assert (control_desc["status"], control_desc.get("error")) == ("FAILED", "States.Timeout"), (
        f"the 0 s timeout execution ended {control_desc['status']!r}: "
        f"{control_desc.get('error')!r} {control_desc.get('cause')!r}")
    events = _history(sfn, control)
    scheduled = [e["activityScheduledEventDetails"] for e in events
                 if e["type"] == "ActivityScheduled"]
    assert len(scheduled) == 1 and scheduled[0]["resource"] == activity, (
        f"ActivityScheduled events for the 0 s timeout were {scheduled!r}")
    assert scheduled[0].get("timeoutInSeconds") == 0, (
        f"ActivityScheduled carried timeoutInSeconds {scheduled[0].get('timeoutInSeconds')!r}")
    activity_kinds = [e["type"] for e in events if e["type"].startswith("Activity")]
    assert activity_kinds == ["ActivityScheduled", "ActivityStarted", "ActivityTimedOut"], (
        f"the 0 s timeout activity recorded {activity_kinds!r}")

    refused = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps({"limit": -1}))["executionArn"]
    desc = _finished(ctx, sfn, refused)
    expected_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        "The value referenced by TimeoutSecondsPath must be an integer between 0 and 99999999 "
        "but was -1")
    assert (desc["status"], desc.get("error"), desc.get("cause")) == (
        "FAILED", "States.Runtime", expected_cause), (
        f"the -1 timeout execution ended {desc['status']!r} {desc.get('error')!r} "
        f"{desc.get('cause')!r}")
    kinds = [e["type"] for e in _history(sfn, refused)]
    assert kinds == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
        f"history of the -1 timeout execution was {kinds!r}; nothing may be scheduled")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
