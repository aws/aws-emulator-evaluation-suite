"""parallel-branch-failure-aborts-a-nested-parallel-in-flight."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-failure-aborts-a-nested-parallel-in-flight"
GROUP = "parallel-errors"
SERVICES = ["stepfunctions"]

_ERROR = "Audit.Rejected"
_CAUSE = "ledger totals do not balance"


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
    name = ctx.unique_name("sim2real-sfn-parabort-")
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


def _activity(ctx, sfn, label: str) -> str:
    arn = sfn.create_activity(name=ctx.unique_name(f"sim2real-sfn-{label}-"),
                              tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=arn),
                             "ActivityDoesNotExist"))
    return arn


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    """Create the state machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfn-parabort-")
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


def _start(ctx, sfn, machine_arn: str) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]

    def stop_if_running():
        if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=exec_arn)

    ctx.on_cleanup(_teardown(stop_if_running, "ExecutionDoesNotExist"))
    return exec_arn


def _claim(ctx, worker, activity_arn: str) -> dict:
    """Long-poll the activity until it hands this worker a task; at most three polls."""
    for _ in range(3):
        task = worker.get_activity_task(activityArn=activity_arn,
                                        workerName=ctx.unique_name("sim2real-worker-"))
        if task.get("taskToken"):
            return task
    raise AssertionError("the activity handed out no task across three long polls")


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


def _names(events: list, detail: str) -> list:
    return sorted(e[detail]["name"] for e in events if detail in e)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Parallel branch failing while its sibling branch is inside a nested Parallel reports that
    nested Parallel as ParallelStateAborted: it never exits, and its claimed task is aborted."""
    sfn = ctx.client("stepfunctions")
    worker = ctx.client("stepfunctions", config=Config(read_timeout=75))
    role_arn = _execution_role(ctx)
    reconcile = _activity(ctx, sfn, "reconcile")
    audit = _activity(ctx, sfn, "audit")
    definition = {
        "TimeoutSeconds": 240,
        "StartAt": "Close",
        "States": {
            "Close": {
                "Type": "Parallel",
                "Branches": [
                    {"StartAt": "Audit", "States": {
                        "Audit": {"Type": "Task", "Resource": audit, "TimeoutSeconds": 180,
                                  "End": True}}},
                    {"StartAt": "Books", "States": {
                        "Books": {"Type": "Parallel", "End": True, "Branches": [
                            {"StartAt": "Reconcile", "States": {
                                "Reconcile": {"Type": "Task", "Resource": reconcile,
                                              "TimeoutSeconds": 180, "End": True}}}]}}},
                ],
                "Catch": [{"ErrorEquals": [_ERROR], "Next": "Reopen"}],
                "End": True,
            },
            "Reopen": {"Type": "Pass", "End": True},
        },
    }
    machine = _create_machine(ctx, sfn, definition, role_arn)

    # Twin control: both workers succeed, so both Parallel states succeed and exit.
    control = _start(ctx, sfn, machine)
    rec = _claim(ctx, worker, reconcile)
    aud = _claim(ctx, worker, audit)
    sfn.send_task_success(taskToken=rec["taskToken"], output=json.dumps({"balanced": True}))
    sfn.send_task_success(taskToken=aud["taskToken"], output=json.dumps({"audited": True}))
    done, control_events = _finish(ctx, sfn, control)
    control_types = [e["type"] for e in control_events]
    assert done["status"] == "SUCCEEDED", f"control execution ended {done!r}"
    assert json.loads(done["output"]) == [{"audited": True}, [{"balanced": True}]], (
        f"control Parallel output was {done['output']!r}"
    )
    assert control_types.count("ParallelStateSucceeded") == 2, (
        f"control history types: {control_types!r}"
    )
    assert "ParallelStateAborted" not in control_types, (
        f"a control Parallel was aborted: {control_types!r}"
    )

    # Subject: the nested branch holds its claimed task while the audit worker reports failure.
    subject = _start(ctx, sfn, machine)
    _claim(ctx, worker, reconcile)
    aud = _claim(ctx, worker, audit)
    sfn.send_task_failure(taskToken=aud["taskToken"], error=_ERROR, cause=_CAUSE)
    final, events = _finish(ctx, sfn, subject)
    types = [e["type"] for e in events]
    assert final["status"] == "SUCCEEDED", (
        f"the caught branch failure should let the execution succeed, got {final['status']!r} "
        f"error={final.get('error')!r} cause={final.get('cause')!r}"
    )
    assert json.loads(final["output"]) == {"Error": _ERROR, "Cause": _CAUSE}, (
        f"the Catch output was {final['output']!r}"
    )
    assert types.count("ParallelStateAborted") == 1, (
        f"expected the nested Parallel to be aborted once; history types: {types!r}"
    )
    assert types.count("ParallelStateFailed") == 1 and "ParallelStateSucceeded" not in types, (
        f"the outer Parallel must fail and no Parallel succeed: {types!r}"
    )
    assert _names(events, "stateEnteredEventDetails").count("Books") == 1, (
        f"the nested Parallel was not entered once: {_names(events, 'stateEnteredEventDetails')!r}"
    )
    exited = _names(events, "stateExitedEventDetails")
    assert "Books" not in exited and "Close" in exited, (
        f"the aborted nested Parallel must never exit while the outer one does: {exited!r}"
    )
    # Both branches' Task states are closed by the failure: neither exits, each is aborted once.
    assert types.count("TaskStateAborted") == 2 and "TaskStateExited" not in types, (
        f"each open Task state must be aborted once and none exit: {types!r}"
    )
    assert "ActivitySucceeded" not in types, f"the held task was completed: {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
