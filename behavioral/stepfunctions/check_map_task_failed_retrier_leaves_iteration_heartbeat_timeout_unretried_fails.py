"""map-task-failed-retrier-leaves-iteration-heartbeat-timeout-unretried-fails."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-task-failed-retrier-leaves-iteration-heartbeat-timeout-unretried-fails"
GROUP = "error-handling"
SERVICES = ["stepfunctions"]

_HEARTBEAT_S = 5
_LABEL = "map-hb-retry"


def _absent_is_done(undo, *absent: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(20.0, min(cap_s, left - 45.0)))


def _map_with_retrier(activity: str, error_name: str) -> dict:
    """A one-item-at-a-time Map over a silent-able worker, retried once on ``error_name``."""
    return {"StartAt": "Ship", "States": {"Ship": {
        "Type": "Map", "ItemsPath": "$.crates", "MaxConcurrency": 1,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "INLINE"},
            "StartAt": "Load",
            "States": {"Load": {"Type": "Task", "Resource": activity,
                                "HeartbeatSeconds": _HEARTBEAT_S, "TimeoutSeconds": 120,
                                "End": True}},
        },
        "ResultPath": "$.loaded",
        "Retry": [{"ErrorEquals": [error_name], "IntervalSeconds": 1, "MaxAttempts": 1,
                   "BackoffRate": 1.0}],
        "End": True,
    }}}


def _retire(sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with no execution left on its role."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING",
                                      maxResults=1)["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine is {status!r} 30 s after its delete")
        time.sleep(2)


def _create_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    name = ctx.unique_name("sim2real-sm-mhb-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": _LABEL}])["stateMachineArn"]
            break
        except ClientError as exc:
            # The role created just before may not be assumable yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_absent_is_done(lambda: _retire(sfn, arn), "StateMachineDoesNotExist"))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        f"CreateStateMachine returned an ARN of another shape: {arn!r}"
    )
    return arn


def _begin(ctx, sfn, machine: str, crates: list) -> str:
    arn = sfn.start_execution(stateMachineArn=machine,
                              input=json.dumps({"crates": crates}))["executionArn"]

    def stop(a=arn) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_absent_is_done(stop, "ExecutionDoesNotExist"))
    return arn


def _take(ctx, sfn, activity: str) -> dict:
    deadline = _deadline(ctx, 150.0)
    while time.monotonic() < deadline:
        task = sfn.get_activity_task(activityArn=activity, workerName="loader")
        if task.get("taskToken"):
            return task
    raise AssertionError("no iteration task reached the worker while the execution ran")


def _ended(ctx, sfn, execution: str) -> dict:
    deadline = _deadline(ctx, 150.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1)


def _history(sfn, execution: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Map retrier naming States.TaskFailed leaves an iteration's heartbeat timeout unretried and
    the execution fails States.Timeout; a retrier naming States.HeartbeatTimeout reruns the Map.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    # GetActivityTask long-polls for up to 60 s, so the read timeout has to outlast it.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-mhb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_absent_is_done(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    act_name = ctx.unique_name("sim2real-act-mhb-")
    activity = sfn.create_activity(name=act_name,
                                   tags=[{"key": "sim2real", "value": _LABEL}])["activityArn"]
    ctx.on_cleanup(_absent_is_done(lambda: sfn.delete_activity(activityArn=activity),
                                   "ActivityDoesNotExist"))
    assert activity == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{act_name}", (
        f"CreateActivity returned an ARN of another shape: {activity!r}"
    )
    named = _create_machine(ctx, sfn, role_arn,
                            _map_with_retrier(activity, "States.HeartbeatTimeout"))
    wildcard = _create_machine(ctx, sfn, role_arn,
                               _map_with_retrier(activity, "States.TaskFailed"))

    rerun = _begin(ctx, sfn, named, ["crate-1"])
    silent = _take(ctx, sfn, activity)
    answered = _take(ctx, sfn, activity)
    assert json.loads(answered["input"]) == "crate-1", (
        f"the rerun Map handed the worker {answered['input']!r}, expected the item 'crate-1'"
    )
    assert answered["taskToken"] != silent["taskToken"], "the rerun reused the lapsed task token"
    sfn.send_task_success(taskToken=answered["taskToken"], output=json.dumps({"crate": 1}))
    end = _ended(ctx, sfn, rerun)
    assert end["status"] == "SUCCEEDED", (
        f"the Map retried on States.HeartbeatTimeout ended {end['status']!r} ({end.get('error')!r})"
    )
    assert json.loads(end["output"]) == {"crates": ["crate-1"], "loaded": [{"crate": 1}]}, (
        f"the rerun Map produced {end['output']!r}"
    )
    events = _history(sfn, rerun)
    kinds = [e["type"] for e in events]
    assert (kinds.count("ActivityScheduled"), kinds.count("ActivityTimedOut")) == (2, 1), (
        f"the rerun history scheduled {kinds.count('ActivityScheduled')} and timed out "
        f"{kinds.count('ActivityTimedOut')} task(s), expected 2 and 1"
    )

    unretried = _begin(ctx, sfn, wildcard, ["crate-2"])
    _take(ctx, sfn, activity)
    end = _ended(ctx, sfn, unretried)
    assert (end["status"], end.get("error")) == ("FAILED", "States.Timeout"), (
        f"the Map retried on States.TaskFailed ended {end['status']!r} with {end.get('error')!r}, "
        f"expected FAILED with States.Timeout"
    )
    kinds = [e["type"] for e in _history(sfn, unretried)]
    assert (kinds.count("ActivityScheduled"), kinds.count("ActivityTimedOut")) == (1, 1), (
        f"the unretried history scheduled {kinds.count('ActivityScheduled')} and timed out "
        f"{kinds.count('ActivityTimedOut')} task(s), expected 1 and 1"
    )
    assert "output" not in end, f"the failed execution still produced output {end['output']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
