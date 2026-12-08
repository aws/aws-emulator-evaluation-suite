"""target-map-value-outside-allowed-pattern-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-map-value-outside-allowed-pattern-rejected"
GROUP = "automation-targets"
SERVICES = ["ssm"]

_SETTLED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
            "CompletedWithFailure"}
_RUN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_PATTERN = "^PT[0-9]S$"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(5.0, left - 30.0)


def _await_run(ssm, run_id: str, budget_s: float) -> dict:
    """Poll GetAutomationExecution until the run reaches a settled status."""
    deadline = time.monotonic() + budget_s
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _SETTLED:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(
                f"run still {run['AutomationExecutionStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _runs_of(ssm, name: str) -> list[dict]:
    rows: list[dict] = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [name]}]
    ):
        rows.extend(page["AutomationExecutionMetadataList"])
    return rows


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lone target map whose value breaks its runbook parameter's allowedPattern is refused at
    start and runs nothing, while the same map with the legal neighbour value runs to success.
    """
    ssm = ctx.client("ssm")
    runbook = ctx.unique_name("sim2real-behav-mappat-")
    content = {
        "schemaVersion": "0.3",
        "description": "Holds for the single-digit duration it is handed.",
        "parameters": {"Hold": {"type": "String", "default": "PT1S", "allowedPattern": _PATTERN}},
        "mainSteps": [
            {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "{{ Hold }}"}}
        ],
    }
    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(content), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=runbook: ssm.delete_document(Name=n), "InvalidDocument"))
    deadline = time.monotonic() + 60
    while ssm.describe_document(Name=runbook)["Document"]["Status"] != "Active":
        if time.monotonic() > deadline:
            raise AssertionError("the runbook did not become Active within 60s")
        time.sleep(2)

    bad = "PT10S"
    got = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=runbook, TargetMaps=[{"Hold": [bad]}], MaxConcurrency="1", MaxErrors="0",
    ))
    expected = (
        "InvalidAutomationExecutionParametersException",
        f'Parameter "Hold" has value "{bad}" not matching "{_PATTERN}".',
    )
    assert got == expected, f"a target map holding {bad!r} answered {got!r}, expected {expected!r}"

    started = ssm.start_automation_execution(
        DocumentName=runbook, TargetMaps=[{"Hold": ["PT9S"]}], MaxConcurrency="1", MaxErrors="0",
    )
    parent_id = started["AutomationExecutionId"]
    assert _RUN_ID.match(parent_id), f"the run id {parent_id!r} is not a UUID"
    done = _await_run(ssm, parent_id, _budget(ctx, 240))
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the neighbouring map's run ended {done['AutomationExecutionStatus']!r}, "
        "expected 'Success'"
    )
    handed = sorted(st["Inputs"]["Hold"] for st in done["StepExecutions"])
    assert handed == ["PT9S"], f"the child was handed {handed!r}, expected ['PT9S']"

    # The refused start must have left no run, parent or child, beside the control's two.
    deadline = time.monotonic() + 60
    while True:
        rows = _runs_of(ssm, runbook)
        if len(rows) >= 2 or time.monotonic() > deadline:
            break
        time.sleep(2)
    parents = [r["AutomationExecutionId"] for r in rows if not r.get("ParentAutomationExecutionId")]
    kids = [r for r in rows if r.get("ParentAutomationExecutionId") == parent_id]
    assert (parents, len(rows)) == ([parent_id], 2), (
        f"the runbook lists {len(parents)} parent run(s) and {len(rows)} run(s) in all; expected "
        "only the control's parent and its one child"
    )
    assert len(kids) == 1, f"the control lists {len(kids)} child run(s), expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
