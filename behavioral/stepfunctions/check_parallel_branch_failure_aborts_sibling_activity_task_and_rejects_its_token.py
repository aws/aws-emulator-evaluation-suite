"""parallel-branch-failure-aborts-sibling-activity-task-and-rejects-its-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-failure-aborts-sibling-activity-task-and-rejects-its-token"
GROUP = "parallel"
SERVICES = ["stepfunctions"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _ignore_missing(undo, *codes):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn):
    """(code, message) of the refused call; an accepted call is a failure in its own right."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _drop_machine(sfn, arn):
    """Delete, then read until the machine is gone or marked DELETING, which starts no new run."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(1.5)
    raise AssertionError(f"the state machine still reads {status!r} 30 s after its delete")


def _claim(sfn, activity_arn, worker):
    """One long poll for the activity's task; an empty token means nothing was scheduled."""
    for _ in range(3):
        task = sfn.get_activity_task(activityArn=activity_arn, workerName=worker)
        if task.get("taskToken"):
            return task
    raise AssertionError(f"no task was handed out for activity {activity_arn.rsplit(':', 1)[-1]!r}")


def _finish(sfn, arn, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s} s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """When one Parallel branch fails, the sibling branch's running activity Task is recorded as
    TaskStateAborted and the token its worker holds is refused, though it was live a moment before.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    activities = {}
    for part in ("fails", "lingers"):
        arn = sfn.create_activity(
            name=ctx.unique_name(f"sim2real-pbab-{part}-"), tags=[{"key": "sim2real", "value": CHECK}]
        )["activityArn"]
        ctx.on_cleanup(
            _ignore_missing(lambda a=arn: sfn.delete_activity(activityArn=a), "ActivityDoesNotExist")
        )
        activities[part] = arn

    role = ctx.unique_name("sim2real-pbab-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    definition = {
        "StartAt": "Both",
        "States": {
            "Both": {
                "Type": "Parallel",
                "End": True,
                "Branches": [
                    {
                        "StartAt": "Short",
                        "States": {
                            "Short": {"Type": "Task", "Resource": activities["fails"], "End": True}
                        },
                    },
                    {
                        "StartAt": "Long",
                        "States": {
                            "Long": {
                                "Type": "Task",
                                "Resource": activities["lingers"],
                                "TimeoutSeconds": 240,
                                "End": True,
                            }
                        },
                    },
                ],
            }
        },
    }
    pause = 1.0
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-pbab-sm-"),
                definition=json.dumps(definition),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not assumable by the service for a few seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    ctx.on_cleanup(_ignore_missing(lambda: _drop_machine(sfn, machine), "StateMachineDoesNotExist"))

    execution = sfn.start_execution(stateMachineArn=machine, input=json.dumps({"order": 7}))[
        "executionArn"
    ]
    ctx.on_cleanup(
        _ignore_missing(lambda: sfn.stop_execution(executionArn=execution), "ExecutionDoesNotExist")
    )

    lingering = _claim(sfn, activities["lingers"], "slow-worker")
    assert json.loads(lingering["input"]) == {"order": 7}, f"the Long task got input {lingering['input']!r}"
    # Positive control: while the branch runs, its worker's token is accepted.
    sfn.send_task_heartbeat(taskToken=lingering["taskToken"])

    failing = _claim(sfn, activities["fails"], "fast-worker")
    sfn.send_task_failure(taskToken=failing["taskToken"], error="Branch.Broken", cause="worker gave up")

    desc = _finish(sfn, execution)
    assert desc["status"] == "FAILED", f"the execution ended {desc['status']!r}"
    assert desc.get("error") == "Branch.Broken", (
        f"the Parallel state must fail with the failing branch's error; got {desc.get('error')!r}"
    )

    events = []
    kwargs = {"executionArn": execution, "maxResults": 200}
    while True:
        page = sfn.get_execution_history(**kwargs)
        events.extend(page["events"])
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    types = [e["type"] for e in events]

    aborted = [e["id"] for e in events if e["type"] == "TaskStateAborted"]
    entered = [e["id"] for e in events if e["type"] == "TaskStateEntered"]
    # Neither Task state exits: the failed one and its cut-short sibling are each recorded aborted.
    assert len(entered) == 2 and len(aborted) == 2, (
        f"expected both entered Task states to be aborted; the history was {types!r}"
    )
    failed_at = types.index("ActivityFailed")
    assert all(i > events[failed_at]["id"] for i in aborted), (
        f"a Task state is aborted only after the branch failure: {types!r}"
    )
    assert "ActivitySucceeded" not in types and "TaskStateExited" not in types, (
        f"no task may complete once its branch is cut short: {types!r}"
    )
    assert types.count("ActivityFailed") == 1, f"the failing worker's failure is recorded once: {types!r}"
    assert "ParallelStateFailed" in types and types[-1] == "ExecutionFailed", (
        f"the Parallel state fails and ends the execution: {types!r}"
    )

    token = lingering["taskToken"]
    for name, call in (
        ("SendTaskSuccess", lambda: sfn.send_task_success(taskToken=token, output=json.dumps({"late": True}))),
        ("SendTaskHeartbeat", lambda: sfn.send_task_heartbeat(taskToken=token)),
    ):
        code, message = _refusal(call)
        assert code == "TaskTimedOut", f"{name} with the aborted task's token answered {code!r}"
        lingers_name = activities["lingers"].rsplit(":", 1)[-1]
        assert message.startswith("Task Timed Out: '") and message.endswith(f":activity:{lingers_name}'"), (
            f"{name} refused the aborted task's token with {message!r}, "
            "expected the 'Task Timed Out: ' prefix naming the lingering activity"
        )

    after = [e["type"] for e in sfn.get_execution_history(executionArn=execution, maxResults=200)["events"]]
    assert after == types, (
        f"the refused late success must leave the history unchanged: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
