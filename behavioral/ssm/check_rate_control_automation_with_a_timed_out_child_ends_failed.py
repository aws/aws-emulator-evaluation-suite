"""rate-control-automation-with-a-timed-out-child-ends-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rate-control-automation-with-a-timed-out-child-ends-failed"
GROUP = "automation-rate-control"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
         "CompletedWithFailure"}
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _runbook() -> str:
    """A runbook whose one step pauses for its parameter, capped at 10 s."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real per-value pause",
        "parameters": {"Pause": {"type": "String", "description": "ISO 8601 pause length"}},
        "mainSteps": [{
            "name": "Pause",
            "action": "aws:sleep",
            "timeoutSeconds": 10,
            "inputs": {"Duration": "{{ Pause }}"},
        }],
    })


def _delete_document(ssm, name: str):
    def delete() -> None:
        try:
            ssm.delete_document(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    return delete


def _stop_if_running(ssm, execution_id: str):
    def stop() -> None:
        try:
            status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
                "AutomationExecution"
            ]["AutomationExecutionStatus"]
            if status not in _DONE:
                ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AutomationExecutionNotFoundException":
                raise

    return stop


def _metadata(ssm, key: str, value: str) -> list[dict]:
    found = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": key, "Values": [value]}]
    ):
        found.extend(page["AutomationExecutionMetadataList"])
    return found


def _settle(ssm, ctx, parent: str) -> dict:
    """The parent's metadata, polled until it reaches a terminal status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else min(300.0, left - 60))
    while True:
        rows = _metadata(ssm, "ExecutionId", parent)
        if rows and rows[0]["AutomationExecutionStatus"] in _DONE:
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"parent execution not terminal at the deadline: {rows!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rate-control automation over two parameter values, one child succeeding and one timing
    out, ends its parent Failed while each child keeps its own terminal status.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-scale.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-ratectl-rb-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_document(ssm, name))

    parent = ssm.start_automation_execution(
        DocumentName=name,
        TargetParameterName="Pause",
        Targets=[{"Key": "ParameterValues", "Values": ["PT1S", "PT60S"]}],
        MaxConcurrency="2",
        MaxErrors="1",
    )["AutomationExecutionId"]
    ctx.on_cleanup(_stop_if_running(ssm, parent))
    assert _UUID.fullmatch(parent), (
        f"StartAutomationExecution returned a {len(parent)}-character id, expected a 36-character "
        "UUID of 8-4-4-4-12 hex groups"
    )

    done = _settle(ssm, ctx, parent)
    by_pause = {}
    for child in _metadata(ssm, "ParentExecutionId", parent):
        own = ssm.get_automation_execution(
            AutomationExecutionId=child["AutomationExecutionId"]
        )["AutomationExecution"]
        pause = tuple(own.get("Parameters", {}).get("Pause", []))
        by_pause.setdefault(pause, []).append(child["AutomationExecutionStatus"])
    assert by_pause == {("PT1S",): ["Success"], ("PT60S",): ["TimedOut"]}, (
        f"child statuses by Pause value were {by_pause!r}, expected the PT1S child Success and "
        "the PT60S child TimedOut, one child each"
    )
    assert done["AutomationExecutionStatus"] == "Failed", (
        f"the parent of one successful and one timed-out child reported "
        f"{done['AutomationExecutionStatus']!r}, expected 'Failed'"
    )
    parent_full = ssm.get_automation_execution(AutomationExecutionId=parent)["AutomationExecution"]
    assert parent_full["AutomationExecutionStatus"] == done["AutomationExecutionStatus"], (
        f"GetAutomationExecution reported {parent_full['AutomationExecutionStatus']!r}, "
        f"DescribeAutomationExecutions {done['AutomationExecutionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
