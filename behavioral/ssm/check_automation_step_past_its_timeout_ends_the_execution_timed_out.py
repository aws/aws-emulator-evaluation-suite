"""automation-step-past-its-timeout-ends-the-execution-timed-out."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-past-its-timeout-ends-the-execution-timed-out"
GROUP = "automation-timeouts"
SERVICES = ["ssm"]

_STEP = "HoldOn"
_TIMEOUT_S = 10
_DONE = {"Success", "Failed", "TimedOut", "Cancelled"}
_EXECUTION_ID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _runbook() -> str:
    """A one-step runbook whose pause length is a parameter and whose step is capped at 10 s."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real pause bounded by a step timeout",
        "parameters": {"Pause": {"type": "String", "description": "ISO 8601 pause length"}},
        "mainSteps": [{
            "name": _STEP,
            "action": "aws:sleep",
            "timeoutSeconds": _TIMEOUT_S,
            "inputs": {"Duration": "{{ Pause }}"},
        }],
    })


def _settle(ssm, ctx, execution_id: str) -> dict:
    """GetAutomationExecution polled until the execution reaches a terminal status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60))
    while True:
        execution = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]
        if execution["AutomationExecutionStatus"] in _DONE:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {execution['AutomationExecutionStatus']!r} at the deadline"
            )
        time.sleep(2)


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


def _delete_document(ssm, name: str):
    def delete() -> None:
        try:
            ssm.delete_document(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    return delete


def _assert_execution_id(execution_id: str) -> None:
    """StartAutomationExecution names each run by a UUID."""
    assert _EXECUTION_ID.fullmatch(execution_id), (
        f"StartAutomationExecution returned a {len(execution_id)}-character id, expected a "
        "36-character UUID of 8-4-4-4-12 hex groups"
    )


def _step(ssm, execution_id: str) -> dict:
    steps = ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
        "StepExecutions"
    ]
    assert [s["StepName"] for s in steps] == [_STEP], (
        f"expected exactly the one step {_STEP!r}, got {[s['StepName'] for s in steps]!r}"
    )
    return steps[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A step that outlives its timeoutSeconds under the default Abort ends the step and the
    whole automation TimedOut, while the same runbook with a short pause ends in Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-timeout-rb-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_document(ssm, name))

    quick = ssm.start_automation_execution(DocumentName=name, Parameters={"Pause": ["PT1S"]})[
        "AutomationExecutionId"
    ]
    ctx.on_cleanup(_stop_if_running(ssm, quick))
    _assert_execution_id(quick)
    slow = ssm.start_automation_execution(DocumentName=name, Parameters={"Pause": ["PT90S"]})[
        "AutomationExecutionId"
    ]
    ctx.on_cleanup(_stop_if_running(ssm, slow))
    _assert_execution_id(slow)

    quick_done = _settle(ssm, ctx, quick)
    assert quick_done["AutomationExecutionStatus"] == "Success", (
        f"a 1 s pause under a {_TIMEOUT_S} s timeout ended "
        f"{quick_done['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    assert _step(ssm, quick)["StepStatus"] == "Success", "the quick step did not end in Success"

    slow_done = _settle(ssm, ctx, slow)
    assert slow_done["AutomationExecutionStatus"] == "TimedOut", (
        f"a 90 s pause under a {_TIMEOUT_S} s timeout ended "
        f"{slow_done['AutomationExecutionStatus']!r}, expected 'TimedOut'"
    )
    slow_step = _step(ssm, slow)
    assert slow_step["StepStatus"] == "TimedOut", (
        f"the step over its timeout ended {slow_step['StepStatus']!r}, expected 'TimedOut'"
    )
    listed = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "ExecutionId", "Values": [slow]}]
    ):
        listed.extend(page["AutomationExecutionMetadataList"])
    assert [m["AutomationExecutionStatus"] for m in listed] == ["TimedOut"], (
        f"DescribeAutomationExecutions reported {[m['AutomationExecutionStatus'] for m in listed]!r}"
        " for the timed-out execution, expected ['TimedOut']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
