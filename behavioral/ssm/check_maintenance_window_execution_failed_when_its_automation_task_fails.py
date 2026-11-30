"""maintenance-window-execution-failed-when-its-automation-task-fails."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-execution-failed-when-its-automation-task-fails"
GROUP = "maintenance-windows"
SERVICES = ["ssm", "iam"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_RUNBOOK_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "Exited", "CompletedWithSuccess",
                 "CompletedWithFailure"}
_SCRIPT = (
    "def entry(events, context):\n"
    "    if events['outcome'] != 'pass':\n"
    "        raise RuntimeError('runbook asked to stop here')\n"
    "    return {'outcome': events['outcome']}\n"
)


def _runbook(outcome: str) -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real one-step runbook",
        "mainSteps": [{
            "name": "decide",
            "action": "aws:executeScript",
            "inputs": {"Runtime": "python3.11", "Handler": "entry", "Script": _SCRIPT,
                       "InputPayload": {"outcome": outcome}},
        }],
    })


def _swallow(undo, *gone: str):
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return runner


def _window_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-mwfail-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution",
                   "ssm:DescribeAutomationStepExecutions", "ssm:StopAutomationExecution"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="run-runbooks", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow(lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-runbooks"),
                            "NoSuchEntity"))
    return arn


def _settle_runbooks(ssm, doc: str, budget_s: float) -> None:
    """Stop any run of ``doc`` still going and wait until every run has ended."""
    deadline = time.monotonic() + budget_s
    stopped: set[str] = set()
    while True:
        runs = ssm.describe_automation_executions(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}])["AutomationExecutionMetadataList"]
        live = [r for r in runs if r["DocumentName"] == doc
                and r["AutomationExecutionStatus"] not in _RUNBOOK_DONE]
        if not live:
            return
        for r in live:
            if r["AutomationExecutionId"] not in stopped:
                ssm.stop_automation_execution(AutomationExecutionId=r["AutomationExecutionId"])
                stopped.add(r["AutomationExecutionId"])
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} run(s) of the runbook still live after {budget_s}s")
        time.sleep(2)


def _make_runbook(ctx, ssm, outcome: str) -> str:
    name = ctx.unique_name(f"sim2real-mwfail-{outcome}-")
    ssm.create_document(Name=name, Content=_runbook(outcome), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=_TAG)
    ctx.on_cleanup(_swallow(lambda: ssm.delete_document(Name=name, Force=True),
                            "InvalidDocument"))
    ctx.on_cleanup(lambda: _settle_runbooks(ssm, name, 120))
    return name


def _make_window(ctx, ssm, schedule: str, role_arn: str, runbook: str) -> str:
    window = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwfail-"), Schedule=schedule, Duration=1, Cutoff=0,
        AllowUnassociatedTargets=True, Tags=_TAG,
    )["WindowId"]
    ctx.on_cleanup(_swallow(lambda: ssm.delete_maintenance_window(WindowId=window),
                            "DoesNotExistException"))
    ssm.register_task_with_maintenance_window(
        WindowId=window, TaskArn=runbook, TaskType="AUTOMATION", Priority=1,
        ServiceRoleArn=role_arn,
        TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
    )
    return window


def _listed_executions(ssm, window: str) -> list[dict]:
    pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(WindowId=window)
    return [e for page in pages for e in page["WindowExecutions"]]


def _ended_execution(ctx, ssm, window: str) -> dict:
    """The window's one execution as DescribeMaintenanceWindowExecutions lists it once it ended."""
    deadline = time.monotonic() + min(420.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        listed = _listed_executions(ssm, window)
        if listed and all(e["Status"] in _WINDOW_DONE for e in listed):
            return listed[0] if len(listed) == 1 else {"many": listed}
        if time.monotonic() > deadline:
            raise AssertionError(f"window never listed an ended execution; listed {listed!r}")
        time.sleep(2)


def _runbook_run(ssm, execution_id: str) -> dict:
    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    assert len(tasks) == 1, f"expected the execution to hold its one task, got {tasks!r}"
    invocations = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=execution_id, TaskId=tasks[0]["TaskExecutionId"],
    )["WindowExecutionTaskInvocationIdentities"]
    assert len(invocations) == 1, f"expected one task invocation, got {invocations!r}"
    run = ssm.get_automation_execution(
        AutomationExecutionId=invocations[0]["ExecutionId"])["AutomationExecution"]
    return {"task": tasks[0]["Status"], "run": run}


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A window whose only Automation task fails is listed FAILED by DescribeMaintenanceWindowExecutions,
    while a twin window fired at the same at() instant with a passing runbook is listed SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindowExecutions.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    role_arn = _window_role(ctx, iam)
    passing = _make_runbook(ctx, ssm, "pass")
    failing = _make_runbook(ctx, ssm, "stop")

    fire = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)).replace(
        second=0, microsecond=0)
    schedule = f"at({fire.strftime('%Y-%m-%dT%H:%M:%S')})"
    control = _make_window(ctx, ssm, schedule, role_arn, passing)
    broken = _make_window(ctx, ssm, schedule, role_arn, failing)

    control_run = _ended_execution(ctx, ssm, control)
    broken_run = _ended_execution(ctx, ssm, broken)

    assert control_run.get("Status") == "SUCCESS", (
        f"the twin window with a passing runbook should be listed SUCCESS, got {control_run!r}"
    )
    assert broken_run.get("Status") == "FAILED", (
        f"the window whose runbook raises should be listed FAILED, got {broken_run!r}"
    )

    control_detail = _runbook_run(ssm, control_run["WindowExecutionId"])
    broken_detail = _runbook_run(ssm, broken_run["WindowExecutionId"])
    assert control_detail["task"] == "SUCCESS", (
        f"the passing window's task ended {control_detail['task']!r}, expected SUCCESS"
    )
    assert broken_detail["task"] == "FAILED", (
        f"the failing window's task ended {broken_detail['task']!r}, expected FAILED"
    )
    assert control_detail["run"]["DocumentName"] == passing, (
        "the passing window's invocation ran a different runbook"
    )
    assert control_detail["run"]["AutomationExecutionStatus"] == "Success", (
        f"the passing runbook ended {control_detail['run']['AutomationExecutionStatus']!r}"
    )
    assert broken_detail["run"]["DocumentName"] == failing, (
        "the failing window's invocation ran a different runbook"
    )
    assert broken_detail["run"]["AutomationExecutionStatus"] == "Failed", (
        f"the raising runbook ended {broken_detail['run']['AutomationExecutionStatus']!r}, expected Failed"
    )
    steps = {s["StepName"]: s["StepStatus"] for s in broken_detail["run"]["StepExecutions"]}
    assert steps == {"decide": "Failed"}, f"the raising runbook's steps were {steps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
