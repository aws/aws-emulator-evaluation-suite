"""maintenance-window-executions-list-newest-first."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-executions-list-newest-first"
GROUP = "pagination"
SERVICES = ["ssm"]

_WINDOW_DONE = {"SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED", "SKIPPED_OVERLAPPING"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _executions(ssm, window_id: str, filters: list[dict] | None = None) -> list[dict]:
    """Every execution of the window, following NextToken, in the order AWS lists them."""
    rows: list[dict] = []
    token = None
    for _ in range(20):
        kwargs = {"WindowId": window_id, "MaxResults": 10}
        if filters:
            kwargs["Filters"] = filters
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_maintenance_window_executions(**kwargs)
        rows.extend(page["WindowExecutions"])
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError("DescribeMaintenanceWindowExecutions kept issuing tokens past 20 pages")


def _service_role(ctx, iam) -> str:
    """A role Systems Manager assumes to start the window's runbook, deleted at cleanup."""
    name = ctx.unique_name("sim2real-mwrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ssm:StartAutomationExecution",
                    "ssm:GetAutomationExecution",
                    "ssm:DescribeAutomationExecutions",
                    "ssm:DescribeAutomationStepExecutions",
                    "ssm:StopAutomationExecution",
                ],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="start-runbook", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="start-runbook"),
            "NoSuchEntity",
        )
    )
    return arn


def _retire_window(ssm, window_id: str, budget_s: float) -> None:
    """Delete the window, then wait for every execution it started to finish before the role goes."""
    try:
        ssm.delete_maintenance_window(WindowId=window_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DoesNotExistException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        live = [e for e in _executions(ssm, window_id) if e["Status"] not in _WINDOW_DONE]
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} window execution(s) still running at cleanup")
        time.sleep(2)


def _iso(moment: datetime) -> str:
    """The instant as a UTC ISO 8601 string, for failure messages."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-cron-and-rate-expressions.html
@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """DescribeMaintenanceWindowExecutions lists the runs a per-minute window just produced, each
    once and newest first by start time, and each run of its runbook task ends SUCCESS.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindowExecutions.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    role_arn = _service_role(ctx, iam)

    doc = ctx.unique_name("sim2real-mwbook-")
    runbook = {
        "schemaVersion": "0.3",
        "description": "A single short pause.",
        "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    }
    ssm.create_document(
        Name=doc,
        Content=json.dumps(runbook),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-mwlist-"),
        Schedule="cron(0/1 * * * ? *)",
        ScheduleTimezone="UTC",
        Duration=1,
        Cutoff=0,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(lambda wid=window_id: _retire_window(ssm, wid, 50.0))

    ssm.register_task_with_maintenance_window(
        WindowId=window_id,
        TaskArn=doc,
        TaskType="AUTOMATION",
        ServiceRoleArn=role_arn,
        Priority=1,
        TaskInvocationParameters={"Automation": {"DocumentVersion": "$DEFAULT"}},
    )

    # Two firings of the per-minute schedule, both finished.
    budget = min(330.0, ctx.time_left() - 150)
    deadline = time.monotonic() + budget
    while True:
        rows = _executions(ssm, window_id)
        done = [e for e in rows if e["Status"] in _WINDOW_DONE]
        if len(done) >= 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget:.0f}s the window had executions {rows!r}")
        time.sleep(2)

    assert {e["WindowId"] for e in rows} == {window_id}, "an execution named another window"
    ids = [e["WindowExecutionId"] for e in rows]
    assert len(ids) == len(set(ids)), f"an execution was listed twice: {ids!r}"
    starts = [e["StartTime"] for e in rows]
    assert starts == sorted(starts, reverse=True), (
        f"executions are not listed newest first: {[_iso(s) for s in starts]!r}"
    )

    newer, older = done[0], done[1]
    assert newer["StartTime"] > older["StartTime"], (
        f"the two finished runs share a start time {_iso(newer['StartTime'])}"
    )
    statuses = [e["Status"] for e in (newer, older)]
    assert statuses == ["SUCCESS", "SUCCESS"], f"the two finished runs ended {statuses!r}"

    # A second read lists the same finished runs in the same relative order.
    again = [e["WindowExecutionId"] for e in _executions(ssm, window_id)]
    pair = [newer["WindowExecutionId"], older["WindowExecutionId"]]
    assert [i for i in again if i in pair] == pair, (
        f"a second listing ordered the two finished runs as {[i for i in again if i in pair]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
