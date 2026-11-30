"""rate-control-target-parameter-the-runbook-lacks-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rate-control-target-parameter-the-runbook-lacks-rejected"
GROUP = "automation-rate-control"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "TimedOut", "Cancelled"}
_UNDECLARED = "Interval"
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _runbook() -> str:
    """A runbook declaring only the Pause parameter its single sleep step reads."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real declared-parameter pause",
        "parameters": {"Pause": {"type": "String", "default": "PT1S",
                                 "description": "ISO 8601 pause length"}},
        "mainSteps": [{
            "name": "Pause",
            "action": "aws:sleep",
            "inputs": {"Duration": "{{ Pause }}"},
        }],
    })


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the start to be refused, but it returned {result!r}")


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


def _runs_of(ssm, document: str) -> list[dict]:
    found = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]
    ):
        found.extend(page["AutomationExecutionMetadataList"])
    return [r for r in found if r["DocumentName"] == document]


def _strays(runs: list[dict], parent: str) -> int:
    """How many listed runs are neither the control parent nor one of its children."""
    return sum(
        1 for r in runs
        if r["AutomationExecutionId"] != parent and r.get("ParentAutomationExecutionId") != parent
    )


def _settled_parent(ssm, ctx, document: str, parent: str) -> list[dict]:
    """Every run of ``document``, polled until the control's parent is terminal."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else min(180.0, left - 60))
    while True:
        runs = _runs_of(ssm, document)
        states = {r["AutomationExecutionId"]: r["AutomationExecutionStatus"] for r in runs}
        if states.get(parent) in _DONE:
            return runs
        if time.monotonic() > deadline:
            raise AssertionError(f"control run not terminal at the deadline: {states!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rate-control start whose TargetParameterName is not a parameter of the runbook is
    refused and starts nothing, while the same start naming the declared parameter runs its one
    child to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/running-automations-scale.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-ratectl-param-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_document(ssm, name))

    code, message = _refusal(lambda: ssm.start_automation_execution(
        DocumentName=name,
        TargetParameterName=_UNDECLARED,
        Targets=[{"Key": "ParameterValues", "Values": ["PT1S"]}],
        MaxConcurrency="1",
        MaxErrors="0",
    ))
    assert (code, message) == (
        "InvalidAutomationExecutionParametersException",
        f"Undefined execution inputs: [{_UNDECLARED}].",
    ), (
        f"a TargetParameterName the runbook does not declare was refused with {code!r}: "
        f"{message!r}"
    )

    parent = ssm.start_automation_execution(
        DocumentName=name,
        TargetParameterName="Pause",
        Targets=[{"Key": "ParameterValues", "Values": ["PT1S"]}],
        MaxConcurrency="1",
        MaxErrors="0",
    )["AutomationExecutionId"]
    ctx.on_cleanup(_stop_if_running(ssm, parent))
    assert _UUID.fullmatch(parent), (
        f"StartAutomationExecution returned a {len(parent)}-character id, expected a 36-character "
        "UUID of 8-4-4-4-12 hex groups"
    )

    runs = _settled_parent(ssm, ctx, name, parent)
    by_id = {r["AutomationExecutionId"]: r for r in runs}
    assert by_id[parent]["AutomationExecutionStatus"] == "Success", (
        f"the control naming the declared parameter ended {by_id[parent]['AutomationExecutionStatus']!r}"
    )
    children = [
        r["AutomationExecutionStatus"] for r in runs
        if r.get("ParentAutomationExecutionId") == parent
    ]
    assert children == ["Success"], (
        f"the control over one parameter value listed child statuses {children!r} among the "
        "runbook's runs, expected exactly one child ending Success"
    )

    assert _strays(runs, parent) == 0, (
        f"the refused start left {_strays(runs, parent)} run(s) of the runbook beside the control"
    )
    reread = _runs_of(ssm, name)
    assert _strays(reread, parent) == 0, (
        f"a second listing of the runbook showed {_strays(reread, parent)} run(s) beside the "
        "control and its child, expected none"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
