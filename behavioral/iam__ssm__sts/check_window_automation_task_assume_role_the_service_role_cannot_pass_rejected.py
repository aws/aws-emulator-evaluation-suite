"""window-automation-task-assume-role-the-service-role-cannot-pass-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "window-automation-task-assume-role-the-service-role-cannot-pass-rejected"
GROUP = "maintenance-window-automation"
SERVICES = ["iam", "ssm", "sts"]

_LABEL = [{"Key": "sim2real", "Value": "mw-automation-passrole"}]
_TRUST_SSM = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
_RUN_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure",
             "CompletedWithSuccess", "Rejected", "Exited"}
_NO_PASS_ROLE = ("The provided role does not contain the iam:PassRole permission, which is required "
                 "when providing a role as a task parameter.")
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}

# One step that reports the identity it ran with, under whatever role the task hands it.
_RUNBOOK = json.dumps({
    "schemaVersion": "0.3",
    "assumeRole": "{{ AutomationAssumeRole }}",
    "parameters": {
        "AutomationAssumeRole": {"type": "String"},
        "Leg": {"type": "String"},
    },
    "mainSteps": [{
        "name": "identity",
        "action": "aws:executeAwsApi",
        "inputs": {"Service": "sts", "Api": "GetCallerIdentity"},
        "outputs": [{"Name": "Arn", "Selector": "$.Arn", "Type": "String"}],
    }],
    "outputs": ["identity.Arn"],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_role(ctx, iam, stem: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST_SSM, Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _runs_of(ssm, doc: str) -> list[dict]:
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}])
    return [r for p in pages for r in p["AutomationExecutionMetadataList"] if r["DocumentName"] == doc]


def _settle(ssm, doc: str, budget_s: float) -> None:
    """Stop any run of ``doc`` still going and wait for every run to end."""
    deadline = time.monotonic() + budget_s
    stopped: set[str] = set()
    while True:
        live = [r["AutomationExecutionId"] for r in _runs_of(ssm, doc)
                if r["AutomationExecutionStatus"] not in _RUN_DONE]
        if not live:
            return
        for rid in set(live) - stopped:
            ssm.stop_automation_execution(AutomationExecutionId=rid)
            stopped.add(rid)
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} runbook run(s) still going after {budget_s}s")
        time.sleep(2)


def _finished(ctx, ssm, window: str) -> dict:
    """The one execution of ``window`` once it is listed in an ended status."""
    left = ctx.time_left()
    budget = 480.0 if left is None else max(30.0, min(480.0, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        pages = ssm.get_paginator("describe_maintenance_window_executions").paginate(WindowId=window)
        listed = [e for p in pages for e in p["WindowExecutions"]]
        if listed and all(e["Status"] in _WINDOW_DONE for e in listed):
            assert len(listed) == 1, f"the one-shot window ran {len(listed)} times"
            return listed[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the window had not ended within {budget:.0f}s; listed {listed!r}")
        time.sleep(2)


def _invocations(ssm, execution_id: str, docs: dict[str, str]) -> dict[str, tuple[dict, dict]]:
    """``{leg: (task, invocation)}`` for the window execution's tasks, by the runbook each ran."""
    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    assert len(tasks) == 2, f"the window execution held {len(tasks)} task(s), expected 2"
    leg_of = {doc: leg for leg, doc in docs.items()}
    out: dict[str, tuple[dict, dict]] = {}
    for task in tasks:
        invs = ssm.describe_maintenance_window_execution_task_invocations(
            WindowExecutionId=execution_id, TaskId=task["TaskExecutionId"],
        )["WindowExecutionTaskInvocationIdentities"]
        assert len(invs) == 1, f"a targetless task made {len(invs)} invocations"
        out[leg_of.get(task["TaskArn"], "unknown")] = (task, invs[0])
    return out


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c7", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A window Automation task naming an AutomationAssumeRole its service role may not pass fails
    without starting a run, while a sibling task naming a passable role runs as that role.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-maintenance-assign-tasks.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-setup.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    service_role, service_role_arn = _new_role(ctx, iam, "mwsvc")
    allowed_role, allowed_role_arn = _new_role(ctx, iam, "mwok")
    _, withheld_role_arn = _new_role(ctx, iam, "mwno")
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution",
                    "ssm:DescribeAutomationStepExecutions", "ssm:StopAutomationExecution"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": allowed_role_arn},
    ]})
    iam.put_role_policy(RoleName=service_role, PolicyName="pass-one-role", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=service_role,
                                                            PolicyName="pass-one-role"),
                             "NoSuchEntity"))

    docs: dict[str, str] = {}
    for leg in ("allowed", "withheld"):
        doc = ctx.unique_name(f"sim2real-xsvc-pr{leg}-")
        ssm.create_document(Name=doc, Content=_RUNBOOK, DocumentType="Automation",
                            DocumentFormat="JSON", Tags=_LABEL)
        ctx.on_cleanup(_teardown(lambda d=doc: ssm.delete_document(Name=d, Force=True),
                                 "InvalidDocument"))
        ctx.on_cleanup(lambda d=doc: _settle(ssm, d, 120.0))
        docs[leg] = doc

    at = (datetime.datetime.now(datetime.timezone.utc)
          + datetime.timedelta(seconds=180)).replace(second=0, microsecond=0)
    window = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mwpass-"), Schedule=f"at({at:%Y-%m-%dT%H:%M:%S})",
        ScheduleTimezone="UTC", Duration=1, Cutoff=0, AllowUnassociatedTargets=True, Tags=_LABEL,
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window),
                             "DoesNotExistException"))
    for leg, role_arn in (("allowed", allowed_role_arn), ("withheld", withheld_role_arn)):
        ssm.register_task_with_maintenance_window(
            WindowId=window, TaskArn=docs[leg], TaskType="AUTOMATION", Priority=1,
            ServiceRoleArn=service_role_arn,
            TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT", "Parameters": {
                "Leg": [leg], "AutomationAssumeRole": [role_arn]}}},
        )

    execution = _finished(ctx, ssm, window)
    legs = _invocations(ssm, execution["WindowExecutionId"], docs)
    assert sorted(legs) == ["allowed", "withheld"], f"invocations found for legs {sorted(legs)!r}"
    ok_task, ok_inv = legs["allowed"]
    bad_task, bad_inv = legs["withheld"]
    detail = {k: bad_inv.get(k) for k in ("Status", "StatusDetails", "ExecutionId")}

    # The passable leg: its run went ahead under the role it named.
    assert ok_task["Status"] == "SUCCESS", f"the passable task ended {ok_task['Status']!r}"
    run_ok = ssm.get_automation_execution(
        AutomationExecutionId=ok_inv["ExecutionId"])["AutomationExecution"]
    ran_as = run_ok["Outputs"]["identity.Arn"][0]
    assert ran_as.split(":")[5].split("/")[:2] == ["assumed-role", allowed_role], (
        f"the passable task's step ran as {ran_as.split(':')[5].split('/')[:2]!r}, "
        f"expected role {allowed_role!r}")

    # The withheld leg: refused before any run began.
    assert execution["Status"] == "FAILED", f"the window execution ended {execution['Status']!r}"
    assert bad_task["Status"] == "FAILED", f"the withheld task ended {bad_task['Status']!r}; {detail!r}"
    assert bad_inv["Status"] == "FAILED", f"the withheld invocation: {detail!r}"
    assert not bad_inv.get("ExecutionId"), f"the withheld invocation started a run: {detail!r}"
    assert bad_inv.get("StatusDetails") == _NO_PASS_ROLE, f"the withheld invocation: {detail!r}"
    withheld_runs = _runs_of(ssm, docs["withheld"])
    assert withheld_runs == [], (
        f"the withheld task's runbook ran {len(withheld_runs)} time(s); it should never start")
    allowed_runs = [r["AutomationExecutionId"] for r in _runs_of(ssm, docs["allowed"])]
    assert allowed_runs == [ok_inv["ExecutionId"]], (
        f"the passable task's runbook ran {len(allowed_runs)} time(s), expected the one run")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
