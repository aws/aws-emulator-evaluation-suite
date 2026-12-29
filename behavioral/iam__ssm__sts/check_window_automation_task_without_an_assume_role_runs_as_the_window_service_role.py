"""window-automation-task-without-an-assume-role-runs-as-the-window-service-role."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "window-automation-task-without-an-assume-role-runs-as-the-window-service-role"
GROUP = "maintenance-window-automation"
SERVICES = ["iam", "ssm", "sts"]

_LABEL = [{"Key": "sim2real", "Value": "mw-automation-identity"}]
_TRUST_SSM = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
_RUN_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure",
             "CompletedWithSuccess", "Rejected", "Exited"}
_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}

# The step reports the caller identity it ran with; the assume role is empty unless a task sets it.
_RUNBOOK = json.dumps({
    "schemaVersion": "0.3",
    "assumeRole": "{{ AutomationAssumeRole }}",
    "parameters": {
        "AutomationAssumeRole": {"type": "String", "default": ""},
        "Leg": {"type": "String"},
    },
    "mainSteps": [{
        "name": "whoami",
        "action": "aws:executeAwsApi",
        "inputs": {"Service": "sts", "Api": "GetCallerIdentity"},
        "outputs": [{"Name": "Arn", "Selector": "$.Arn", "Type": "String"}],
    }],
    "outputs": ["whoami.Arn"],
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


def _role(ctx, iam, stem: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST_SSM, Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _drain_runs(ssm, doc: str, budget_s: float) -> None:
    """Wait until no run of ``doc`` is still going, stopping any that is."""
    deadline = time.monotonic() + budget_s
    stopped: set[str] = set()
    while True:
        pages = ssm.get_paginator("describe_automation_executions").paginate(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}])
        live = [r["AutomationExecutionId"] for p in pages for r in p["AutomationExecutionMetadataList"]
                if r["DocumentName"] == doc and r["AutomationExecutionStatus"] not in _RUN_DONE]
        if not live:
            return
        for run_id in set(live) - stopped:
            ssm.stop_automation_execution(AutomationExecutionId=run_id)
            stopped.add(run_id)
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} run(s) of the runbook still going after {budget_s}s")
        time.sleep(2)


def _ended_execution(ctx, ssm, window: str) -> dict:
    """The window's execution once DescribeMaintenanceWindowExecutions lists it ended."""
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
            raise AssertionError(f"no ended window execution within {budget:.0f}s; listed {listed!r}")
        time.sleep(2)


def _runs_by_leg(ssm, execution_id: str) -> dict[str, dict]:
    """Each task's Automation run in one window execution, keyed by its Leg parameter."""
    tasks = ssm.describe_maintenance_window_execution_tasks(
        WindowExecutionId=execution_id)["WindowExecutionTaskIdentities"]
    states = sorted(t["Status"] for t in tasks)
    assert states == ["SUCCESS", "SUCCESS"], f"the two window tasks ended {states!r}"
    found: dict[str, dict] = {}
    for task in tasks:
        invocations = ssm.describe_maintenance_window_execution_task_invocations(
            WindowExecutionId=execution_id, TaskId=task["TaskExecutionId"],
        )["WindowExecutionTaskInvocationIdentities"]
        assert len(invocations) == 1, f"a targetless task made {len(invocations)} invocations"
        run = ssm.get_automation_execution(
            AutomationExecutionId=invocations[0]["ExecutionId"])["AutomationExecution"]
        found[run["Parameters"]["Leg"][0]] = run
    return found


def _role_of(session_arn: str) -> tuple[str, str]:
    """``(account, role name)`` of an assumed-role session ARN."""
    parts = session_arn.split(":", 5)
    assert len(parts) == 6 and parts[2] == "sts", f"not an STS ARN: {session_arn!r}"
    kind, _, rest = parts[5].partition("/")
    assert kind == "assumed-role" and "/" in rest, f"not an assumed-role session: {session_arn!r}"
    return parts[4], rest.split("/", 1)[0]


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A window Automation task given no AutomationAssumeRole runs its steps as the window's service
    role, while a sibling task that names a role in its parameters runs as that role.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-maintenance-assign-tasks.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    window_role, window_role_arn = _role(ctx, iam, "mwsvc")
    step_role, step_role_arn = _role(ctx, iam, "mwstep")
    grant = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution",
                    "ssm:DescribeAutomationStepExecutions", "ssm:StopAutomationExecution"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": step_role_arn},
    ]})
    iam.put_role_policy(RoleName=window_role, PolicyName="start-runbooks", PolicyDocument=grant)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=window_role,
                                                            PolicyName="start-runbooks"),
                             "NoSuchEntity"))

    doc = ctx.unique_name("sim2real-xsvc-whoami-")
    ssm.create_document(Name=doc, Content=_RUNBOOK, DocumentType="Automation",
                        DocumentFormat="JSON", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc, Force=True), "InvalidDocument"))
    ctx.on_cleanup(lambda: _drain_runs(ssm, doc, 120.0))

    fire = (datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(seconds=180)).replace(second=0, microsecond=0)
    window = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"), Schedule=f"at({fire:%Y-%m-%dT%H:%M:%S})",
        ScheduleTimezone="UTC", Duration=1, Cutoff=0, AllowUnassociatedTargets=True, Tags=_LABEL,
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window),
                             "DoesNotExistException"))
    for leg, extra in (("implicit", {}), ("explicit", {"AutomationAssumeRole": [step_role_arn]})):
        ssm.register_task_with_maintenance_window(
            WindowId=window, TaskArn=doc, TaskType="AUTOMATION", Priority=1,
            ServiceRoleArn=window_role_arn,
            TaskInvocationParameters={"Automation": {
                "DocumentVersion": "$DEFAULT", "Parameters": {"Leg": [leg], **extra}}},
        )

    execution = _ended_execution(ctx, ssm, window)
    assert execution["Status"] == "SUCCESS", f"the window execution ended {execution!r}"
    runs = _runs_by_leg(ssm, execution["WindowExecutionId"])
    assert sorted(runs) == ["explicit", "implicit"], f"runs found for legs {sorted(runs)!r}"

    implicit, explicit = runs["implicit"], runs["explicit"]
    assert implicit["AutomationExecutionStatus"] == "Success", (
        f"the task without an assume role ended {implicit['AutomationExecutionStatus']!r}")
    assert explicit["AutomationExecutionStatus"] == "Success", (
        f"the task naming a role ended {explicit['AutomationExecutionStatus']!r}")

    implicit_as = _role_of(implicit["Outputs"]["whoami.Arn"][0])
    explicit_as = _role_of(explicit["Outputs"]["whoami.Arn"][0])
    assert implicit_as == (ctx.account, window_role), (
        f"with no AutomationAssumeRole the step should run as the window service role; it ran as "
        f"role {implicit_as[1]!r} (window role {window_role!r}, step role {step_role!r})")
    assert explicit_as == (ctx.account, step_role), (
        f"with AutomationAssumeRole set the step should run as that role; it ran as role "
        f"{explicit_as[1]!r} (window role {window_role!r}, step role {step_role!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
