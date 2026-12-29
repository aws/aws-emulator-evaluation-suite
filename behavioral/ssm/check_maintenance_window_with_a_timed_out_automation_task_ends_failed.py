"""maintenance-window-with-a-timed-out-automation-task-ends-failed."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-with-a-timed-out-automation-task-ends-failed"
GROUP = "maintenance-windows"
SERVICES = ["ssm", "iam"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_WINDOW_END = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_RUN_END = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
            "CompletedWithFailure", "Exited"}
_STEP_LIMIT_S = 5
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _pause_runbook(duration: str) -> str:
    """One aws:sleep step for ``duration``, with a step timeout of a few seconds."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real bounded pause",
        "mainSteps": [{"name": "Rest", "action": "aws:sleep", "timeoutSeconds": _STEP_LIMIT_S,
                       "inputs": {"Duration": duration}}],
    })


def _ignore_missing(undo, code: str):
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return runner


def _task_role(ctx, iam) -> str:
    """A role Systems Manager assumes to start and read the window's runbook runs."""
    name = ctx.unique_name("sim2real-mwtimeout-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned ARN {arn!r} for role {name!r}")
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution",
                   "ssm:StopAutomationExecution"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="start-runbooks",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="start-runbooks"),
        "NoSuchEntity"))
    return arn


def _quiesce(ssm, runbook: str, budget_s: float):
    """Cancel any run of ``runbook`` still going and wait until none is live."""
    def quiesce() -> None:
        until = time.monotonic() + budget_s
        cancelled: set[str] = set()
        while True:
            live = []
            for page in ssm.get_paginator("describe_automation_executions").paginate(
                    Filters=[{"Key": "DocumentNamePrefix", "Values": [runbook]}]):
                live.extend(r for r in page["AutomationExecutionMetadataList"]
                            if r["DocumentName"] == runbook
                            and r["AutomationExecutionStatus"] not in _RUN_END)
            if not live:
                return
            for r in live:
                if r["AutomationExecutionId"] not in cancelled:
                    ssm.stop_automation_execution(AutomationExecutionId=r["AutomationExecutionId"])
                    cancelled.add(r["AutomationExecutionId"])
            if time.monotonic() > until:
                raise AssertionError(f"{len(live)} run(s) of a window runbook still live")
            time.sleep(2)
    return quiesce


def _runbook(ctx, ssm, label: str, duration: str) -> str:
    name = ctx.unique_name(f"sim2real-mwtimeout-{label}-")
    ssm.create_document(Name=name, Content=_pause_runbook(duration), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=_LABEL)
    ctx.on_cleanup(_ignore_missing(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    ctx.on_cleanup(_quiesce(ssm, name, 120.0))
    return name


def _window(ctx, ssm, schedule: str, role_arn: str, runbook: str) -> str:
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwtimeout-"), Schedule=schedule, Duration=1, Cutoff=0,
        AllowUnassociatedTargets=True, Tags=_LABEL)["WindowId"]
    ctx.on_cleanup(_ignore_missing(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                                   "DoesNotExistException"))
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), (
        f"CreateMaintenanceWindow returned id {window_id!r}")
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=runbook, TaskType="AUTOMATION", Priority=1,
        ServiceRoleArn=role_arn,
        TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}})
    return window_id


def _ended(ctx, ssm, window_id: str) -> dict:
    """The window's one execution, polled until DescribeMaintenanceWindowExecutions shows it ended."""
    left = ctx.time_left()
    until = time.monotonic() + (480.0 if left is None else max(5.0, min(480.0, left - 90.0)))
    while True:
        rows = [e for page in ssm.get_paginator("describe_maintenance_window_executions").paginate(
            WindowId=window_id) for e in page["WindowExecutions"]]
        if rows and all(e["Status"] in _WINDOW_END for e in rows):
            assert len(rows) == 1, f"the at() window ran {len(rows)} times, expected once"
            assert rows[0]["WindowId"] == window_id and re.fullmatch(
                _UUID, rows[0]["WindowExecutionId"]), (
                f"the window's execution was listed as {rows[0]!r}")
            return rows[0]
        if time.monotonic() > until:
            raise AssertionError(
                f"window execution not ended at the deadline: {[e['Status'] for e in rows]!r}")
        time.sleep(2)


def _trace(ssm, execution_id: str) -> dict:
    """The execution's own read, its one task, that task's one invocation and the runbook run."""
    own = ssm.get_maintenance_window_execution(WindowExecutionId=execution_id)
    assert own["WindowExecutionId"] == execution_id, (
        f"GetMaintenanceWindowExecution answered for {own['WindowExecutionId']!r}")
    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    assert len(tasks) == 1, f"the execution held {len(tasks)} tasks, expected its one task"
    assert re.fullmatch(_UUID, tasks[0]["TaskExecutionId"]), (
        f"the task execution id was {tasks[0]['TaskExecutionId']!r}, not a UUID")
    calls = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=execution_id, TaskId=tasks[0]["TaskExecutionId"])[
        "WindowExecutionTaskInvocationIdentities"]
    assert len(calls) == 1, f"the task held {len(calls)} invocations, expected one"
    assert re.fullmatch(_UUID, calls[0]["ExecutionId"]), (
        f"the invocation's ExecutionId was {calls[0]['ExecutionId']!r}, not an automation run id")
    runbook_run = ssm.get_automation_execution(AutomationExecutionId=calls[0]["ExecutionId"])[
        "AutomationExecution"]
    return {"own": own, "task": tasks[0], "call": calls[0], "run": runbook_run}


# timing:real-time — schedule: 150 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A window whose Automation task's runbook ends TimedOut ends FAILED with its task FAILED, not
    TIMED_OUT, since the window itself did not overrun; a twin firing at once ends SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetMaintenanceWindowExecution.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    role_arn = _task_role(ctx, iam)
    brief = _runbook(ctx, ssm, "brief", "PT1S")
    overlong = _runbook(ctx, ssm, "overlong", "PT60S")

    fire_at = (datetime.datetime.now(datetime.timezone.utc)
               + datetime.timedelta(seconds=150)).replace(second=0, microsecond=0)
    schedule = f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"
    twin = _window(ctx, ssm, schedule, role_arn, brief)
    late = _window(ctx, ssm, schedule, role_arn, overlong)

    twin_run = _trace(ssm, _ended(ctx, ssm, twin)["WindowExecutionId"])
    late_listed = _ended(ctx, ssm, late)
    late_run = _trace(ssm, late_listed["WindowExecutionId"])

    assert twin_run["run"]["DocumentName"] == brief, "the twin window ran a runbook it was not given"
    assert twin_run["run"]["AutomationExecutionStatus"] == "Success", (
        f"the one-second runbook ended {twin_run['run']['AutomationExecutionStatus']!r}")
    assert (twin_run["task"]["Status"], twin_run["own"]["Status"]) == ("SUCCESS", "SUCCESS"), (
        f"the twin's task and execution ended "
        f"{(twin_run['task']['Status'], twin_run['own']['Status'])!r}, expected SUCCESS twice")

    assert late_run["run"]["DocumentName"] == overlong, "the window ran a runbook it was not given"
    assert late_run["run"]["AutomationExecutionStatus"] == "TimedOut", (
        f"a 60 s pause under a {_STEP_LIMIT_S} s step timeout ended "
        f"{late_run['run']['AutomationExecutionStatus']!r}, expected 'TimedOut'")
    rest = [(s["StepName"], s["StepStatus"]) for s in late_run["run"]["StepExecutions"]]
    assert rest == [("Rest", "TimedOut")], f"the runbook's steps were {rest!r}"
    assert late_run["call"]["Status"] == "FAILED", (
        f"the invocation of a timed-out runbook was {late_run['call']['Status']!r}, "
        "expected 'FAILED'")
    task_view = (late_run["task"]["Status"], late_run["task"].get("StatusDetails"))
    assert task_view == ("FAILED", "The maximum error count was exceeded."), (
        f"the task of a timed-out runbook was {task_view!r}, expected FAILED with the "
        "maximum-error-count detail")
    window_view = (late_run["own"]["Status"], late_run["own"].get("StatusDetails"))
    assert window_view == ("FAILED", "One or more tasks in the orchestration failed."), (
        f"GetMaintenanceWindowExecution reported {window_view!r}, expected FAILED with the "
        "failed-task detail")
    assert late_listed["Status"] == window_view[0], (
        f"DescribeMaintenanceWindowExecutions listed {late_listed['Status']!r}, "
        f"GetMaintenanceWindowExecution {window_view[0]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
