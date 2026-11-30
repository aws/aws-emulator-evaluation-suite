"""automation-in-progress-execution-is-selected-by-its-status-filter."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-in-progress-execution-is-selected-by-its-status-filter"
GROUP = "automation"
SERVICES = ["ssm"]

_FINISHED = ("Success", "Failed", "Cancelled", "TimedOut")

# Two sleeps: the first holds the execution running for far longer than the check lasts.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "sim2real runbook held in its first step",
    "mainSteps": [
        {"name": "firstHold", "action": "aws:sleep", "inputs": {"Duration": "PT15M"}},
        {"name": "secondHold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
    ],
}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _status(ssm, execution_id):
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"
    ]


def _wait_for(ssm, execution_id, wanted, budget_s):
    """Read the execution until its status is one of ``wanted``; fail at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        execution = _status(ssm, execution_id)
        if execution["AutomationExecutionStatus"] in wanted:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {execution['AutomationExecutionStatus']!r} after "
                f"{budget_s:.0f}s, waiting for {wanted!r}"
            )
        time.sleep(2)


def _held_steps(ssm, execution_id, budget_s):
    """Step statuses, read until the first step has started and is held in its sleep."""
    deadline = time.monotonic() + budget_s
    while True:
        steps = {
            s["StepName"]: s["StepStatus"]
            for s in ssm.describe_automation_step_executions(
                AutomationExecutionId=execution_id
            )["StepExecutions"]
        }
        if steps.get("firstHold") not in (None, "Pending"):
            return steps
        if time.monotonic() > deadline:
            raise AssertionError(f"first step never started within {budget_s:.0f}s: {steps!r}")
        time.sleep(2)


def _listed_ids(ssm, doc_name, status):
    """Execution ids DescribeAutomationExecutions returns for this runbook under ``status``."""
    ids, token = [], None
    while True:
        kwargs = {
            "Filters": [
                {"Key": "DocumentNamePrefix", "Values": [doc_name]},
                {"Key": "ExecutionStatus", "Values": [status]},
            ]
        }
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_executions(**kwargs)
        ids += [e["AutomationExecutionId"] for e in page["AutomationExecutionMetadataList"]]
        token = page.get("NextToken")
        if not token:
            return ids


def _stop_and_settle(ssm, execution_id):
    """Cancel the execution and wait until it is finished, so its runbook can be deleted."""
    try:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AutomationExecutionNotFoundException":
            raise
        return
    _wait_for(ssm, execution_id, _FINISHED, 180)


def _delete_document(ssm, name):
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A running automation reports InProgress with its current step and action, is returned by
    the InProgress status filter and by no finished one, and leaves the later step Pending.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-behav-running-")
    ssm.create_document(
        Name=doc_name,
        Content=json.dumps(_RUNBOOK),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_document(ssm, doc_name))

    execution_id = ssm.start_automation_execution(DocumentName=doc_name)["AutomationExecutionId"]
    ctx.on_cleanup(lambda eid=execution_id: _stop_and_settle(ssm, eid))

    budget = min(120.0, _wait_budget(ctx, 60))
    _wait_for(ssm, execution_id, ("InProgress",) + _FINISHED, budget)
    steps = _held_steps(ssm, execution_id, budget)
    assert steps == {"firstHold": "InProgress", "secondHold": "Pending"}, (
        f"step statuses were {steps!r}, expected firstHold InProgress and secondHold Pending"
    )

    running = _status(ssm, execution_id)
    assert running["AutomationExecutionStatus"] == "InProgress", (
        f"an execution held in a 15-minute sleep reads "
        f"{running['AutomationExecutionStatus']!r}, expected 'InProgress'"
    )
    assert running.get("CurrentStepName") == "firstHold", (
        f"CurrentStepName was {running.get('CurrentStepName')!r}, expected 'firstHold'"
    )
    assert running.get("CurrentAction") == "aws:sleep", (
        f"CurrentAction was {running.get('CurrentAction')!r}, expected 'aws:sleep'"
    )
    assert "ExecutionEndTime" not in running, (
        f"a running execution carries ExecutionEndTime {running.get('ExecutionEndTime')!r}"
    )

    in_progress = _listed_ids(ssm, doc_name, "InProgress")
    assert in_progress == [execution_id], (
        f"the InProgress filter returned {len(in_progress)} execution(s) for this runbook, "
        f"own included: {execution_id in in_progress}"
    )
    for finished in _FINISHED:
        listed = _listed_ids(ssm, doc_name, finished)
        assert listed == [], (
            f"the {finished} filter returned {len(listed)} execution(s) for a runbook "
            f"whose only execution is running"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
