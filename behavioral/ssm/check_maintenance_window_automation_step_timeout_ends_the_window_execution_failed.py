"""maintenance-window-automation-step-timeout-ends-the-window-execution-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-automation-step-timeout-ends-the-window-execution-failed"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_SKIPPED = "SKIPPED_OVERLAPPING"
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", _SKIPPED}
_AUTOMATION_DONE = {"Success", "TimedOut", "Cancelled", "Failed", "CompletedWithSuccess",
                    "CompletedWithFailure", "Rejected", "Exited"}
#: The step's own limit is far below the pause it asks for, so only the step timeout ends it.
_STEP_TIMEOUT_S = 15
_PAUSE = "PT90S"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {last!r}")
        time.sleep(2.0)


def _budget(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, or less when the runner's budget is nearly spent."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Automation task whose step exceeds its timeoutSeconds ends TimedOut, and the window
    reports that run as FAILED (invocation, task and window execution), not TIMED_OUT.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_MaintenanceWindowExecution.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-mwstep-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ssm.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}")
    rights = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="run", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="run"),
                             "NoSuchEntity"))

    doc = ctx.unique_name("sim2real-mwstep-")
    content = {"schemaVersion": "0.3", "description": "One pause that outlasts its step limit.",
               "mainSteps": [{"name": "pause", "action": "aws:sleep",
                              "timeoutSeconds": _STEP_TIMEOUT_S, "inputs": {"Duration": _PAUSE}}]}
    ssm.create_document(Name=doc, Content=json.dumps(content), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=_MARK)
    ctx.on_cleanup(_teardown(lambda d=doc: ssm.delete_document(Name=d), "InvalidDocument"))

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwstep-"), Schedule="cron(0/1 * * * ? *)",
        ScheduleTimezone="UTC", Duration=1, Cutoff=0, AllowUnassociatedTargets=False,
        Tags=_MARK)["WindowId"]
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), f"window id has an unexpected shape: {window_id!r}"

    def _runs(w=window_id) -> list:
        pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(WindowId=w)
        return [r for page in pages for r in page["WindowExecutions"]]

    def _automations(d=doc) -> list:
        pages = ssm.get_paginator("describe_automation_executions").paginate(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [d]}])
        return [a for page in pages for a in page["AutomationExecutionMetadataList"]
                if a["DocumentName"] == d]

    def _retire_window(w=window_id) -> None:
        # Stop new runs, let every started run and its automation finish, then delete.
        try:
            ssm.update_maintenance_window(WindowId=w, Enabled=False)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DoesNotExistException":
                return
            raise
        _poll(_runs, lambda rs: all(r["Status"] in _WINDOW_DONE for r in rs),
              "every window execution finished", 240.0)
        _poll(_automations, lambda a: all(x["AutomationExecutionStatus"] in _AUTOMATION_DONE for x in a),
              "every automation the window started finished", 120.0)
        ssm.delete_maintenance_window(WindowId=w)

    ctx.on_cleanup(_retire_window)
    ssm.register_task_with_maintenance_window(
        WindowId=window_id, TaskArn=doc, TaskType="AUTOMATION", ServiceRoleArn=role_arn,
        TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
        Priority=1, Name="pause")

    def _started() -> list:
        return [r for r in _runs() if r["Status"] != _SKIPPED]

    _poll(_started, bool, "a window execution that runs its task", _budget(ctx, 180.0))
    # One run is enough: later firings would only be skipped or repeat it.
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)

    def _first_finished() -> list:
        ran = sorted(_started(), key=lambda r: r["StartTime"])
        return ran[:1] if ran and ran[0]["Status"] in _WINDOW_DONE else []

    first = _poll(_first_finished, bool, "the first window execution finished", _budget(ctx, 240.0))[0]
    execution_id = first["WindowExecutionId"]

    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    assert [(t["TaskType"], t["TaskArn"], t["Status"]) for t in tasks] == [("AUTOMATION", doc, "FAILED")], (
        f"the window execution's tasks read {[(t['TaskType'], t['Status']) for t in tasks]!r}, "
        f"expected one AUTOMATION task of the check's document ending FAILED")
    invocations = ssm.describe_maintenance_window_execution_task_invocations(
        WindowExecutionId=execution_id, TaskId=tasks[0]["TaskExecutionId"]
    )["WindowExecutionTaskInvocationIdentities"]
    assert [i["Status"] for i in invocations] == ["FAILED"], (
        f"the task's invocations read {[i['Status'] for i in invocations]!r}, expected one FAILED")
    automation_id = invocations[0]["ExecutionId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", automation_id), (
        f"the invocation names an automation execution of unexpected shape: {automation_id!r}")

    # The independent read: Automation itself says the step, and so the run, timed out.
    automation = ssm.get_automation_execution(AutomationExecutionId=automation_id)["AutomationExecution"]
    got = (automation["DocumentName"], automation["AutomationExecutionStatus"],
           [(s["StepName"], s["StepStatus"]) for s in automation["StepExecutions"]])
    assert got == (doc, "TimedOut", [("pause", "TimedOut")]), (
        f"the window's automation run read {got[1:]!r}, expected TimedOut with its one step TimedOut")
    assert first["Status"] == "FAILED", (
        f"a window execution whose only task timed out ended {first['Status']!r}, expected 'FAILED'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
