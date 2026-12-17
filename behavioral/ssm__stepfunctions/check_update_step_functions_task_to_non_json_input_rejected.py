"""update-step-functions-task-to-non-json-input-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-step-functions-task-to-non-json-input-rejected"
GROUP = "maintenance-window-tasks"
SERVICES = ["ssm", "stepfunctions"]

_DONE = ("SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING")
_MACHINE = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trusting_role(iam, name: str, service: str, policy: dict | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine once nothing runs on it, then read it as deleting or gone."""
    for _ in range(20):
        if not sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]:
            break
        time.sleep(2)
    else:
        raise AssertionError("an execution was still running when the machine was torn down")
    sfn.delete_state_machine(stateMachineArn=arn)
    try:
        status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    assert status == "DELETING", f"machine status after delete was {status!r}"


def _one_shot_schedule() -> str:
    """An ``at()`` schedule on the UTC minute two minutes ahead, so the window opens once."""
    at = datetime.now(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=2)
    return f"at({at:%Y-%m-%dT%H:%M:%S})"


def _finished_run(ctx, ssm, window_id: str) -> dict:
    """Poll the window's executions until one reaches a finished status."""
    left = ctx.time_left()
    budget = min(300.0, left - 60) if left is not None else 300.0
    deadline = time.monotonic() + budget
    while True:
        pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(
            WindowId=window_id)
        runs = [r for p in pages for r in p["WindowExecutions"] if r["Status"] in _DONE]
        if runs:
            return runs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"window {window_id} had no finished execution in {budget:.0f}s")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the update was accepted; it should have been refused")


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying while its new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_MACHINE), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
    "timing:real-time",
)
def run(ctx) -> None:
    """UpdateMaintenanceWindowTask refuses a STEP_FUNCTIONS Input that is not JSON and keeps the
    stored Input; a JSON update is taken, and the window run starts the machine with that Input.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateMaintenanceWindowTask.html
    """
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    machine_name = ctx.unique_name("sim2real-xsvc-upd-")
    machine_arn_form = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"

    sfn_role = ctx.unique_name("sim2real-xsvc-updfn-")
    sfn_role_arn = _trusting_role(iam, sfn_role, "states.amazonaws.com", None)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, sfn_role), "NoSuchEntity"))

    win_role = ctx.unique_name("sim2real-xsvc-updwin-")
    win_role_arn = _trusting_role(iam, win_role, "ssm.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn_form},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}:*"},
        ]})
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, win_role), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, machine_name, sfn_role_arn)
    ctx.on_cleanup(_teardown(lambda a=machine_arn: _drop_machine(sfn, a),
                             "StateMachineDoesNotExist"))
    assert machine_arn == machine_arn_form, f"machine ARN {machine_arn!r} is not the granted form"

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-updwin-"), Schedule=_one_shot_schedule(),
        Duration=1, Cutoff=0, AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["WindowId"]
    ctx.on_cleanup(_teardown(lambda w=window_id: ssm.delete_maintenance_window(WindowId=w),
                             "DoesNotExistException"))

    first = json.dumps({"stage": "registered"})
    task_id = ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=machine_arn, TaskType="STEP_FUNCTIONS",
        ServiceRoleArn=win_role_arn, Priority=1,
        TaskInvocationParameters={"StepFunctions": {"Input": first}})["WindowTaskId"]

    def update(text: str):
        return ssm.update_maintenance_window_task(
            WindowId=window_id, WindowTaskId=task_id,
            TaskInvocationParameters={"StepFunctions": {"Input": text}})

    got = _refusal(lambda: update("stage=updated"))
    assert got == ("ValidationException",
                   "The Input parameter for Step Functions must be valid JSON."), (
        f"a non-JSON Input update was answered {got!r}"
    )
    kept = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    kept_input = kept["TaskInvocationParameters"]["StepFunctions"]["Input"]
    assert kept_input == first, f"after the refused update the task Input reads {kept_input!r}"

    second = {"stage": "updated"}
    update(json.dumps(second))

    finished = _finished_run(ctx, ssm, window_id)
    assert finished["Status"] == "SUCCESS", (
        f"window execution ended {finished['Status']!r}: {finished.get('StatusDetails')!r}"
    )
    started = [e for p in sfn.get_paginator("list_executions").paginate(
        stateMachineArn=machine_arn) for e in p["executions"]]
    assert len(started) == 1, f"the machine has {len(started)} execution(s), expected one"
    execution = sfn.describe_execution(executionArn=started[0]["executionArn"])
    assert execution["status"] == "SUCCEEDED", f"execution status {execution['status']!r}"
    assert json.loads(execution["input"]) == second, (
        f"the execution started with {execution['input']!r}, expected the updated Input {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
