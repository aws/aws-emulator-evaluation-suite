"""automation-step-executions-list-in-start-order-and-reverse."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-executions-list-in-start-order-and-reverse"
GROUP = "pagination"
SERVICES = ["ssm"]

_STEPS = ("warmUp", "holdOpen", "windDown")
_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithFailure"}


def _runbook() -> str:
    """A runbook of three sequential pauses, so each step starts after the previous one ends."""
    steps = [
        {"name": n, "action": "aws:sleep", "inputs": {"Duration": "PT1S"}} for n in _STEPS
    ]
    return json.dumps(
        {"schemaVersion": "0.3", "description": "Three ordered pauses.", "mainSteps": steps}
    )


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


def _await_terminal(ssm, execution_id: str, budget_s: float) -> str:
    """Poll the execution until it reaches a terminal status and return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"automation still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeAutomationStepExecutions lists a finished run's steps by start time, oldest first
    by default and newest first with ReverseOrder, and one-per-page paging keeps that order.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAutomationStepExecutions.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-steporder-")
    ssm.create_document(
        Name=doc,
        Content=_runbook(),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument")
    )

    execution_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    status = _await_terminal(ssm, execution_id, min(240.0, ctx.time_left() - 30))
    assert status == "Success", f"the three-pause runbook ended {status!r}, expected 'Success'"

    forward = ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
        "StepExecutions"
    ]
    names = [s["StepName"] for s in forward]
    assert names == list(_STEPS), f"default order listed {names!r}, expected {list(_STEPS)!r}"
    starts = [s["ExecutionStartTime"] for s in forward]
    assert starts == sorted(starts), f"default order is not ascending by start time: {starts!r}"
    statuses = [s["StepStatus"] for s in forward]
    assert statuses == ["Success"] * len(_STEPS), f"step statuses were {statuses!r}"

    backward = ssm.describe_automation_step_executions(
        AutomationExecutionId=execution_id, ReverseOrder=True
    )["StepExecutions"]
    reversed_names = [s["StepName"] for s in backward]
    assert reversed_names == list(reversed(_STEPS)), (
        f"ReverseOrder listed {reversed_names!r}, expected {list(reversed(_STEPS))!r}"
    )
    assert [s["StepExecutionId"] for s in backward] == [
        s["StepExecutionId"] for s in reversed(forward)
    ], "ReverseOrder did not return the same step executions as the default order, reversed"

    # One step per page: the tokens walk the same ascending sequence, each step exactly once.
    paged: list[str] = []
    token = None
    for _ in range(len(_STEPS) + 2):
        kwargs = {"AutomationExecutionId": execution_id, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_automation_step_executions(**kwargs)
        assert len(page["StepExecutions"]) <= 1, (
            f"MaxResults=1 returned {len(page['StepExecutions'])} step executions"
        )
        paged.extend(s["StepName"] for s in page["StepExecutions"])
        token = page.get("NextToken")
        if not token:
            break
    assert paged == list(_STEPS), f"paging one step at a time gave {paged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
