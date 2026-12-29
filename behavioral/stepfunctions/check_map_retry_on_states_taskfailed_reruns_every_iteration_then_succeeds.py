"""map-retry-on-states-taskfailed-reruns-every-iteration-then-succeeds."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-retry-on-states-taskfailed-reruns-every-iteration-then-succeeds"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

_JAM_ERROR = "Packing.Jammed"
_JAM_CAUSE = "the second parcel stuck on the belt"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _tolerate(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already removed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 40.0))


def _workflow(activity_arn: str) -> dict:
    """An inline Map, one parcel at a time, retried once as a whole on States.TaskFailed."""
    return {
        "StartAt": "Pack",
        "States": {
            "Pack": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Wrap",
                    "States": {"Wrap": {"Type": "Task", "Resource": activity_arn,
                                        "TimeoutSeconds": 120, "End": True}},
                },
                "ResultPath": "$.wrapped",
                "Retry": [{"ErrorEquals": ["States.TaskFailed"], "IntervalSeconds": 1,
                           "MaxAttempts": 1, "BackoffRate": 1.0}],
                "End": True,
            },
        },
    }


def _retire(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine; finished once unreadable, or DELETING with no execution still running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not live:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"state machine is {status!r} {budget_s:.0f} s after its delete")
        time.sleep(2)


def _new_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, waiting out a freshly made role that is not assumable yet."""
    name = ctx.unique_name("sim2real-sfn-mrt-")
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(definition),
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _take(ctx, sfn, activity_arn: str) -> dict:
    """Long-poll until the activity hands out a task."""
    stop = time.monotonic() + _cap(ctx, 150.0)
    while time.monotonic() < stop:
        got = sfn.get_activity_task(activityArn=activity_arn, workerName="packing-worker")
        if got.get("taskToken"):
            return got
    raise AssertionError("no activity task was handed out before the deadline")


def _settle(ctx, sfn, execution_arn: str) -> dict:
    stop = time.monotonic() + _cap(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError("the execution was still RUNNING at the deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Retry on an inline Map naming States.TaskFailed reruns the Map from its first item after
    one iteration's task fails, so an iteration that already succeeded runs again.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    """
    # GetActivityTask holds the connection for up to 60 s.
    sfn = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-sfn-mrt-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    act_name = ctx.unique_name("sim2real-sfn-mrt-")
    activity_arn = sfn.create_activity(
        name=act_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_tolerate(
        lambda: sfn.delete_activity(activityArn=activity_arn), "ActivityDoesNotExist"))
    assert activity_arn == f"arn:aws:states:{ctx.region}:{ctx.account}:activity:{act_name}", (
        f"activity ARN has an unexpected shape: {activity_arn!r}")

    machine = _new_machine(ctx, sfn, role_arn, _workflow(activity_arn))
    ctx.on_cleanup(lambda m=machine: _retire(sfn, m, 60.0))
    assert re.fullmatch(
        rf"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:sim2real-sfn-mrt-.+",
        machine), f"state machine ARN has an unexpected shape: {machine!r}"

    body = {"batch": "b-31", "parcels": ["p-1", "p-2"]}
    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps(body))["executionArn"]

    def _halt(a=execution) -> None:
        if sfn.describe_execution(executionArn=a)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=a)

    ctx.on_cleanup(_tolerate(_halt, "ExecutionDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(machine.rsplit(':', 1)[1])}:.+",
        execution), f"execution ARN has an unexpected shape: {execution!r}"

    # One item at a time: p-1 is wrapped, p-2 jams, then the retried Map serves both again.
    seen = []
    jammed = False
    for _ in range(4):
        task = _take(ctx, sfn, activity_arn)
        parcel = json.loads(task["input"])
        seen.append(parcel)
        if parcel == "p-2" and not jammed:
            jammed = True
            sfn.send_task_failure(taskToken=task["taskToken"], error=_JAM_ERROR, cause=_JAM_CAUSE)
        else:
            sfn.send_task_success(taskToken=task["taskToken"], output=json.dumps({"wrapped": parcel}))
    assert seen == ["p-1", "p-2", "p-1", "p-2"], (
        f"iteration inputs handed to the worker, in order, were {seen!r}")

    done = _settle(ctx, sfn, execution)
    assert done["status"] == "SUCCEEDED", (
        f"execution ended {done['status']!r} error={done.get('error')!r} cause={done.get('cause')!r}")
    out = json.loads(done["output"])
    assert out == {"batch": "b-31", "parcels": ["p-1", "p-2"],
                   "wrapped": [{"wrapped": "p-1"}, {"wrapped": "p-2"}]}, (
        f"execution output was {out!r}")

    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution)
    events = [e for page in pages for e in page["events"]]
    kinds = [e["type"] for e in events]
    failed = [e["activityFailedEventDetails"] for e in events if e["type"] == "ActivityFailed"]
    assert [(f.get("error"), f.get("cause")) for f in failed] == [(_JAM_ERROR, _JAM_CAUSE)], (
        f"ActivityFailed events carried {failed!r}")
    assert (kinds.count("ActivityScheduled"), kinds.count("ActivitySucceeded")) == (4, 3), (
        f"expected four scheduled iterations and three successes, history was {kinds!r}")
    assert "ExecutionFailed" not in kinds, f"history recorded an execution failure: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
