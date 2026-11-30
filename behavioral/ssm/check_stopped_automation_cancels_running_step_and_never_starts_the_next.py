"""stopped-automation-cancels-running-step-and-never-starts-the-next."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-automation-cancels-running-step-and-never-starts-the-next"
GROUP = "state-machine"
SERVICES = ["ssm"]

_TERMINAL = ("Success", "Failed", "TimedOut", "Cancelled")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real two-step pause runbook",
        "mainSteps": [
            {"name": "longPause", "action": "aws:sleep", "inputs": {"Duration": "PT15M"}},
            {"name": "followUp", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    })


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Cancelling a two-step automation ends it Cancelled with the running step Cancelled and the
    later step never started (still Pending); a repeated cancel leaves it unchanged.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-cancel-two-step-")

    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(), Tags=[{"Key": "sim2real", "Value": CHECK}])

    def _drop_doc(name=doc):
        try:
            ssm.delete_document(Name=name, Force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    ctx.on_cleanup(_drop_doc)

    exec_id = ssm.start_automation_execution(DocumentName=doc)["AutomationExecutionId"]
    assert _EXECUTION_ID.fullmatch(exec_id), (
        f"StartAutomationExecution returned an id of length {len(exec_id)} that is not a UUID"
    )

    def _status(eid=exec_id) -> str:
        got = ssm.get_automation_execution(AutomationExecutionId=eid)
        return got["AutomationExecution"]["AutomationExecutionStatus"]

    def _stop_if_live(eid=exec_id):
        if _status(eid) not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=eid, Type="Cancel")
            _wait_for(lambda: _status(eid), lambda s: s in _TERMINAL, "a terminal status", 120)

    ctx.on_cleanup(_stop_if_live)

    def _steps(eid=exec_id) -> dict:
        pages = ssm.get_paginator("describe_automation_step_executions").paginate(
            AutomationExecutionId=eid)
        return {s["StepName"]: s for page in pages for s in page["StepExecutions"]}

    # The first step must be running before the stop, so the cancel lands mid-step.
    _wait_for(lambda: _steps().get("longPause", {}).get("StepStatus"),
              lambda s: s == "InProgress", "the first step running", 120)

    ssm.stop_automation_execution(AutomationExecutionId=exec_id, Type="Cancel")

    final = _wait_for(_status, lambda s: s in _TERMINAL, "a terminal automation status", 180)
    assert final == "Cancelled", f"a cancelled automation ended {final!r}, expected 'Cancelled'"

    execution = ssm.get_automation_execution(AutomationExecutionId=exec_id)["AutomationExecution"]
    assert execution.get("ExecutionEndTime"), (
        f"a cancelled automation carries no ExecutionEndTime: {sorted(execution)!r}"
    )

    steps = _steps()
    first = steps["longPause"]["StepStatus"]
    assert first == "Cancelled", f"the running step ended {first!r}, expected 'Cancelled'"
    later = steps.get("followUp", {}).get("StepStatus")
    assert later == "Pending", (
        f"the step after a cancelled one reads {later!r}, expected 'Pending' (never started)"
    )

    listed = ssm.describe_automation_executions(
        Filters=[{"Key": "ExecutionId", "Values": [exec_id]}])["AutomationExecutionMetadataList"]
    assert [m["AutomationExecutionStatus"] for m in listed] == ["Cancelled"], (
        f"the execution listing shows {[m['AutomationExecutionStatus'] for m in listed]!r}, "
        "expected exactly ['Cancelled']"
    )

    # A repeated cancel of a finished execution is accepted and changes nothing.
    ssm.stop_automation_execution(AutomationExecutionId=exec_id, Type="Cancel")
    again = ssm.get_automation_execution(AutomationExecutionId=exec_id)["AutomationExecution"]
    assert again["AutomationExecutionStatus"] == "Cancelled", (
        f"a second cancel moved the execution to {again['AutomationExecutionStatus']!r}"
    )
    assert again["ExecutionEndTime"] == execution["ExecutionEndTime"], (
        "a second cancel changed ExecutionEndTime of an already cancelled execution"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
