"""automation-property-wait-step-holds-in-progress-until-released."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-property-wait-step-holds-in-progress-until-released"
GROUP = "automation"
SERVICES = ["ssm"]

_HOLD = "closed"
_RELEASE = "open"
_ENDED = {"Success", "Failed", "TimedOut", "Cancelled"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Waits until a parameter reads open, then reads it back.",
        "parameters": {"GateName": {"type": "String"}},
        "outputs": ["readBack.GateValue"],
        "mainSteps": [
            {
                "name": "gate",
                "action": "aws:waitForAwsResourceProperty",
                "timeoutSeconds": 600,
                "inputs": {
                    "Service": "ssm",
                    "Api": "GetParameter",
                    "Name": "{{ GateName }}",
                    "PropertySelector": "$.Parameter.Value",
                    "DesiredValues": [_RELEASE],
                },
            },
            {
                "name": "readBack",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{ GateName }}"},
                "outputs": [
                    {"Name": "GateValue", "Selector": "$.Parameter.Value", "Type": "String"}
                ],
                "isEnd": True,
            },
        ],
    })


def _wait_document_active(ssm, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return
        assert status == "Creating", f"runbook {name!r} went to {status!r} instead of Active"
        assert time.monotonic() < deadline, f"runbook still {status!r} after {budget_s:.0f}s"
        time.sleep(2)


def _steps(ssm, execution_id: str) -> dict:
    execution = ssm.get_automation_execution(AutomationExecutionId=execution_id)
    return execution["AutomationExecution"]


def _stop_and_settle(ssm, execution_id: str, budget_s: float) -> None:
    """Cancel the execution unless it already ended, then wait until it reports an end state."""
    status = _steps(ssm, execution_id)["AutomationExecutionStatus"]
    if status not in _ENDED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    deadline = time.monotonic() + budget_s
    while _steps(ssm, execution_id)["AutomationExecutionStatus"] not in _ENDED:
        if time.monotonic() > deadline:
            raise AssertionError(f"automation did not reach an end state in {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A property-wait step stays InProgress, with the next step Pending, while the watched
    parameter holds another value; once it matches, both steps and the automation end Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-waitForAwsResourceProperty.html
    """
    ssm = ctx.client("ssm")
    gate = ctx.unique_name("sim2real-gate-")
    document = ctx.unique_name("sim2real-gatebook-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ssm.put_parameter(Name=gate, Value=_HOLD, Type="String", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=gate), "ParameterNotFound"))

    ssm.create_document(Name=document, Content=_runbook(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document),
                             "InvalidDocument"))
    _wait_document_active(ssm, document, _budget_s(ctx, 60.0))

    execution_id = ssm.start_automation_execution(
        DocumentName=document, Parameters={"GateName": [gate]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda eid=execution_id: _stop_and_settle(ssm, eid, _budget_s(ctx, 120.0)))

    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        execution = _steps(ssm, execution_id)
        by_name = {s["StepName"]: s for s in execution.get("StepExecutions", [])}
        gate_status = by_name.get("gate", {}).get("StepStatus")
        if gate_status == "InProgress":
            break
        assert gate_status in (None, "Pending"), (
            f"the gate step reached {gate_status!r} while the parameter still read {_HOLD!r}"
        )
        assert time.monotonic() < deadline, f"the gate step never started: {by_name!r}"
        time.sleep(2)

    # The gate is closed by a value only this check changes, so these reads must agree.
    for _ in range(3):
        execution = _steps(ssm, execution_id)
        by_name = {s["StepName"]: s["StepStatus"] for s in execution["StepExecutions"]}
        assert execution["AutomationExecutionStatus"] == "InProgress", (
            f"automation status {execution['AutomationExecutionStatus']!r} while the gate is closed"
        )
        assert by_name == {"gate": "InProgress", "readBack": "Pending"}, (
            f"while the gate is closed the step statuses were {by_name!r}"
        )
        # fixed-wait: spaces the identical reads apart so they show the hold is stable over time
        time.sleep(2)

    ssm.put_parameter(Name=gate, Value=_RELEASE, Type="String", Overwrite=True)

    deadline = time.monotonic() + _budget_s(ctx, 240.0)
    while True:
        execution = _steps(ssm, execution_id)
        if execution["AutomationExecutionStatus"] in _ENDED:
            break
        assert time.monotonic() < deadline, (
            f"automation still {execution['AutomationExecutionStatus']!r} after release"
        )
        time.sleep(2)

    assert execution["AutomationExecutionStatus"] == "Success", (
        f"released automation ended {execution['AutomationExecutionStatus']!r}: "
        f"{execution.get('FailureMessage')!r}"
    )
    final = {s["StepName"]: s["StepStatus"] for s in execution["StepExecutions"]}
    assert final == {"gate": "Success", "readBack": "Success"}, f"final step statuses {final!r}"
    outputs = execution.get("Outputs", {})
    assert outputs.get("readBack.GateValue") == [_RELEASE], (
        f"automation outputs were {outputs!r}, expected readBack.GateValue == [{_RELEASE!r}]"
    )

    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id
    )
    described = {s["StepName"]: s["StepStatus"] for p in pages for s in p["StepExecutions"]}
    assert described == final, (
        f"DescribeAutomationStepExecutions reported {described!r}, GetAutomationExecution {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
