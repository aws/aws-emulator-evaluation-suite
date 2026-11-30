"""maintenance-window-execution-listed-cancelled-after-cancel-mid-run."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-execution-listed-cancelled-after-cancel-mid-run"
GROUP = "maintenance-windows"
SERVICES = ["ssm", "iam"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}
_RUNBOOK_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "Exited", "CompletedWithSuccess",
                 "CompletedWithFailure"}


def _runbook(pause: str) -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real pause runbook",
        "mainSteps": [{"name": "hold", "action": "aws:sleep", "inputs": {"Duration": pause}}],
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
    name = ctx.unique_name("sim2real-mwcxl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution",
                   "ssm:StopAutomationExecution"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="start-runbooks", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow(lambda: iam.delete_role_policy(RoleName=name, PolicyName="start-runbooks"),
                            "NoSuchEntity"))
    return arn


def _settle_runbooks(ssm, doc: str, budget_s: float) -> None:
    """Stop every run of ``doc`` still going and wait until all of them have ended."""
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


def _make_runbook(ctx, ssm, label: str, pause: str) -> str:
    name = ctx.unique_name(f"sim2real-mwcxl-{label}-")
    ssm.create_document(Name=name, Content=_runbook(pause), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=_TAG)
    ctx.on_cleanup(_swallow(lambda: ssm.delete_document(Name=name, Force=True), "InvalidDocument"))
    ctx.on_cleanup(lambda: _settle_runbooks(ssm, name, 120))
    return name


def _make_window(ctx, ssm, schedule: str, role_arn: str, first: str, second: str) -> str:
    window = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwcxl-"), Schedule=schedule, Duration=1, Cutoff=0,
        AllowUnassociatedTargets=True, Tags=_TAG,
    )["WindowId"]
    ctx.on_cleanup(_swallow(lambda: ssm.delete_maintenance_window(WindowId=window),
                            "DoesNotExistException"))
    # A lower priority number runs first; priority 2 is dispatched only after priority 1 ends.
    for priority, runbook in ((1, first), (2, second)):
        ssm.register_task_with_maintenance_window(
            WindowId=window, TaskArn=runbook, TaskType="AUTOMATION", Priority=priority,
            ServiceRoleArn=role_arn,
            TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
        )
    return window


def _listed(ssm, window: str) -> list[dict]:
    pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(WindowId=window)
    return [e for page in pages for e in page["WindowExecutions"]]


def _wait_listed(ctx, ssm, window: str, done, what: str) -> dict:
    deadline = time.monotonic() + min(420.0, (ctx.time_left() or 600.0) - 60.0)
    while True:
        listed = _listed(ssm, window)
        if len(listed) == 1 and done(listed[0]):
            return listed[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"window never listed {what}; listed {listed!r}")
        time.sleep(2)


def _tasks_by_runbook(ssm, execution_id: str) -> dict[str, dict]:
    ids = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    return {t["TaskArn"]: t for t in ids}


def _started_runs(ssm, execution_id: str, task_id: str) -> list[str]:
    invocations = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=execution_id, TaskId=task_id)["WindowExecutionTaskInvocationIdentities"]
    return [i["ExecutionId"] for i in invocations if i.get("ExecutionId")]


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A window cancelled while its first task runs is listed CANCELLED by DescribeMaintenanceWindowExecutions
    and never starts its queued second task; a twin fired at the same at() instant runs both and is SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CancelMaintenanceWindowExecution.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    role_arn = _window_role(ctx, iam)
    slow = _make_runbook(ctx, ssm, "slow", "PT45S")
    quick = _make_runbook(ctx, ssm, "quick", "PT1S")

    fire = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)).replace(
        second=0, microsecond=0)
    schedule = f"at({fire.strftime('%Y-%m-%dT%H:%M:%S')})"
    twin = _make_window(ctx, ssm, schedule, role_arn, slow, quick)
    target = _make_window(ctx, ssm, schedule, role_arn, slow, quick)

    running = _wait_listed(ctx, ssm, target, lambda e: e["Status"] in _WINDOW_DONE or (
        e["Status"] == "IN_PROGRESS" and slow in _tasks_by_runbook(ssm, e["WindowExecutionId"])
        and _started_runs(ssm, e["WindowExecutionId"],
                          _tasks_by_runbook(ssm, e["WindowExecutionId"])[slow]["TaskExecutionId"])),
        "an execution running its first task")
    assert running["Status"] == "IN_PROGRESS", (
        f"the window ended before its 45 s first task could be cancelled: {running!r}"
    )
    execution_id = running["WindowExecutionId"]
    answer = ssm.cancel_maintenance_window_execution(WindowExecutionId=execution_id)
    assert answer["WindowExecutionId"] == execution_id, (
        "CancelMaintenanceWindowExecution answered for a different execution"
    )

    cancelled = _wait_listed(ctx, ssm, target, lambda e: e["Status"] in _WINDOW_DONE,
                             "an ended execution after the cancel")
    assert cancelled["Status"] == "CANCELLED", (
        f"the cancelled window should be listed CANCELLED, got {cancelled['Status']!r}"
    )
    tasks = _tasks_by_runbook(ssm, execution_id)
    queued = tasks.get(quick)
    never = _started_runs(ssm, execution_id, queued["TaskExecutionId"]) if queued else []
    assert never == [], f"the queued second task started {len(never)} runbook run(s) after the cancel"
    assert queued is None or queued["Status"] == "CANCELLED", (
        f"the queued second task is listed {queued and queued['Status']!r}, expected CANCELLED or unlisted"
    )

    finished = _wait_listed(ctx, ssm, twin, lambda e: e["Status"] in _WINDOW_DONE,
                            "an ended execution for the twin")
    assert finished["Status"] == "SUCCESS", (
        f"the twin window that was not cancelled should be listed SUCCESS, got {finished['Status']!r}"
    )
    twin_tasks = _tasks_by_runbook(ssm, finished["WindowExecutionId"])
    assert set(twin_tasks) == {slow, quick}, f"the twin ran tasks {sorted(twin_tasks)!r}"
    for runbook in (slow, quick):
        assert twin_tasks[runbook]["Status"] == "SUCCESS", (
            f"the twin's task for one runbook ended {twin_tasks[runbook]['Status']!r}"
        )
        runs = _started_runs(ssm, finished["WindowExecutionId"], twin_tasks[runbook]["TaskExecutionId"])
        assert len(runs) == 1, f"the twin's task started {len(runs)} runbook runs, expected 1"
        status = ssm.get_automation_execution(AutomationExecutionId=runs[0])["AutomationExecution"][
            "AutomationExecutionStatus"]
        assert status == "Success", f"the twin's runbook run ended {status!r}, expected Success"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
