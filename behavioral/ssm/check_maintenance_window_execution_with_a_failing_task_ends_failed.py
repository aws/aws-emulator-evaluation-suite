"""maintenance-window-execution-with-a-failing-task-ends-failed."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-execution-with-a-failing-task-ends-failed"
GROUP = "maintenance-window-outcomes"
SERVICES = ["ssm"]

_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_WINDOW_ID = re.compile(r"mw-[0-9a-f]{17}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

_SCRIPT = (
    "def handler(events, context):\n"
    "    if events['outcome'] == 'refuse':\n"
    "        raise ValueError('the runbook was asked to refuse')\n"
    "    return {'outcome': events['outcome']}\n"
)


def _runbook() -> str:
    """One script step that raises when its Outcome parameter is 'refuse'."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real outcome chosen by a parameter",
        "parameters": {"Outcome": {"type": "String", "allowedValues": ["accept", "refuse"]}},
        "mainSteps": [{
            "name": "Decide",
            "action": "aws:executeScript",
            "timeoutSeconds": 120,
            "inputs": {
                "Runtime": "python3.11",
                "Handler": "handler",
                "Script": _SCRIPT,
                "InputPayload": {"outcome": "{{ Outcome }}"},
            },
        }],
    })


def _assert_shape(pattern: re.Pattern, value: str, what: str, expected: str) -> None:
    """``value`` returned as ``what`` matches the documented id form ``expected``."""
    assert pattern.fullmatch(value), (
        f"{what} returned a {len(value)}-character value, expected {expected}"
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam, document_arn: str) -> str:
    """A role the window assumes to start and follow the check's own runbook."""
    name = ctx.unique_name("sim2real-mw-auto-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "ssm.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ssm:StartAutomationExecution",
             "Resource": [document_arn,
                          f"arn:aws:ssm:{ctx.region}:{ctx.account}:automation-execution/*"]},
            {"Effect": "Allow",
             "Action": ["ssm:GetAutomationExecution", "ssm:DescribeAutomationExecutions",
                        "ssm:DescribeAutomationStepExecutions"],
             "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-own-runbook",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-own-runbook"),
        "NoSuchEntity",
    ))
    return arn


def _executions(ssm, window_id: str) -> list[dict]:
    found = []
    for page in ssm.get_paginator("describe_maintenance_window_executions").paginate(
        WindowId=window_id
    ):
        found.extend(page["WindowExecutions"])
    return found


def _first_finished_execution(ssm, ctx, window_id: str) -> dict:
    """The window's one execution, polled until the schedule fires and it reaches a final status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (540.0 if left is None else min(540.0, left - 90))
    while True:
        rows = _executions(ssm, window_id)
        if rows and rows[0]["Status"] in _WINDOW_DONE:
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"window executions at the deadline: {rows!r}")
        time.sleep(2)


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A one-off window running two Automation tasks from one runbook ends FAILED when the task
    whose script raises fails, while the other task's own status stays SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/maintenance-windows-view-results.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    document = ctx.unique_name("sim2real-mw-rb-")
    ssm.create_document(
        Name=document, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    document_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:document/{document}"
    role_arn = _service_role(ctx, iam, document_arn)

    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)
    start = start.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mw-"),
        Schedule=f"at({start.strftime('%Y-%m-%dT%H:%M:%S')})",
        ScheduleTimezone="UTC",
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"
    ))
    _assert_shape(_WINDOW_ID, window_id, "CreateMaintenanceWindow WindowId",
                  "'mw-' and 17 lowercase hex digits")

    for priority, outcome in ((1, "accept"), (2, "refuse")):
        window_task_id = ssm.register_task_with_maintenance_window(
            WindowId=window_id,
            TaskArn=document,
            TaskType="AUTOMATION",
            ServiceRoleArn=role_arn,
            Priority=priority,
            Name=f"sim2real-{outcome}",
            TaskInvocationParameters={
                "Automation": {"Parameters": {"Outcome": [outcome]}},
            },
        )["WindowTaskId"]
        _assert_shape(_UUID, window_task_id, "RegisterTaskWithMaintenanceWindow WindowTaskId",
                      "a 36-character UUID")

    finished = _first_finished_execution(ssm, ctx, window_id)
    execution_id = finished["WindowExecutionId"]
    _assert_shape(_UUID, execution_id, "DescribeMaintenanceWindowExecutions WindowExecutionId",
                  "a 36-character UUID")
    got = ssm.get_maintenance_window_execution(WindowExecutionId=execution_id)
    assert got["Status"] == "FAILED", (
        f"GetMaintenanceWindowExecution reported {got['Status']!r} for a window one of whose "
        "tasks raised, expected 'FAILED'"
    )
    assert finished["Status"] == "FAILED", (
        f"DescribeMaintenanceWindowExecutions reported {finished['Status']!r}, expected 'FAILED'"
    )
    assert len(got["TaskIds"]) == 2, f"expected two task executions, got {len(got['TaskIds'])}"

    tasks = ssm.describe_maintenance_window_execution_tasks(WindowExecutionId=execution_id)[
        "WindowExecutionTaskIdentities"
    ]
    by_priority = {}
    for task in tasks:
        detail = ssm.get_maintenance_window_execution_task(
            WindowExecutionId=execution_id, TaskId=task["TaskExecutionId"]
        )
        by_priority[detail["Priority"]] = (task["Status"], detail["Status"])
    assert by_priority == {1: ("SUCCESS", "SUCCESS"), 2: ("FAILED", "FAILED")}, (
        f"task statuses by priority were {by_priority!r}: expected the accepting task SUCCESS "
        "and the refusing task FAILED in both the list and the task read"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
