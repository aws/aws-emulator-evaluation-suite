"""step-functions-task-with-lambda-invocation-block-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-functions-task-with-lambda-invocation-block-rejected"
GROUP = "maintenance-window-tasks"
SERVICES = ["ssm", "stepfunctions"]

_MISMATCH = (
    "ValidationException",
    "Task Invocation Parameters must contain an entry only for the Task Type specified in the "
    "Window Task.",
)


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: ``undo()`` may report the resource gone only through ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; success is a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the registration should have been refused; AWS returned {answer!r}")


def _unregister_machine(sfn, arn: str) -> None:
    """Delete a machine that never ran; DELETING or gone both mean the delete took."""
    sfn.delete_state_machine(stateMachineArn=arn)
    try:
        status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    if status != "DELETING":
        raise AssertionError(f"state machine status {status!r} after delete")


def _listed(ssm, window_id: str) -> list:
    pager = ssm.get_paginator("describe_maintenance_window_tasks")
    return [t for page in pager.paginate(WindowId=window_id) for t in page["Tasks"]]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A STEP_FUNCTIONS window task is refused when its invocation parameters carry a Lambda
    entry, alone or beside a StepFunctions one; the StepFunctions entry alone registers.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowTaskInvocationParameters.html
    """
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-machine-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = None
    for attempt in range(8):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-audit-"),
                definition=json.dumps(
                    {"StartAt": "Stop", "States": {"Stop": {"Type": "Succeed"}}}
                ),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a role this new yet
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(
        _teardown(lambda arn=machine: _unregister_machine(sfn, arn), "StateMachineDoesNotExist")
    )

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-quarterly-"),
        Schedule="cron(0 6 1 */3 ? *)",
        Duration=3,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                  "DoesNotExistException")
    )

    flow = {"Input": json.dumps({"scope": "quarterly"}), "Name": "quarterly-audit"}
    lambda_entry = {"Payload": json.dumps({"scope": "quarterly"}).encode()}

    def register(params: dict) -> dict:
        return ssm.register_task_with_maintenance_window(
            WindowId=window_id,
            TaskArn=machine,
            TaskType="STEP_FUNCTIONS",
            Priority=3,
            TaskInvocationParameters=params,
        )

    alone = _rejection(lambda: register({"Lambda": lambda_entry}))
    assert alone == _MISMATCH, f"a Lambda entry on a STEP_FUNCTIONS task answered {alone!r}"
    beside = _rejection(lambda: register({"StepFunctions": flow, "Lambda": lambda_entry}))
    assert beside == _MISMATCH, f"a Lambda entry beside the StepFunctions one answered {beside!r}"
    assert _listed(ssm, window_id) == [], "a refused registration left a task on the window"

    task_id = register({"StepFunctions": flow})["WindowTaskId"]
    stored = ssm.get_maintenance_window_task(WindowId=window_id, WindowTaskId=task_id)
    assert stored["TaskType"] == "STEP_FUNCTIONS", f"stored task type {stored['TaskType']!r}"
    assert stored["TaskArn"] == machine, "the stored task does not name the state machine"
    assert stored["TaskInvocationParameters"] == {"StepFunctions": flow}, (
        f"stored invocation parameters {stored['TaskInvocationParameters']!r} differ from {flow!r}"
    )
    assert [t["WindowTaskId"] for t in _listed(ssm, window_id)] == [task_id], (
        "the window does not list exactly the accepted task"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
