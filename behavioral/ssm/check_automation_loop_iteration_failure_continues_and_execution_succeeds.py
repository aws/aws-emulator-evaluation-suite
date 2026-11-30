"""automation-loop-iteration-failure-continues-and-execution-succeeds."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-loop-iteration-failure-continues-and-execution-succeeds"
GROUP = "automation"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "Exited", "CompletedWithSuccess",
          "CompletedWithFailure"}
_SCRIPT = (
    "def entry(events, context):\n"
    "    if events['item'] == 'beta':\n"
    "        raise ValueError('item beta is refused')\n"
    "    return {'echo': events['item'].upper()}\n"
)


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real for-each runbook",
        "mainSteps": [
            {"name": "each", "action": "aws:loop",
             "inputs": {"Iterators": ["alpha", "beta", "gamma"], "Steps": [{
                 "name": "handle", "action": "aws:executeScript", "onFailure": "Continue",
                 "inputs": {"Runtime": "python3.11", "Handler": "entry", "Script": _SCRIPT,
                            "InputPayload": {"item": "{{ each.CurrentIteratorValue }}"}}}]}},
            {"name": "after", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
        ],
    })


def _drop_document(ssm, name: str):
    def undo() -> None:
        try:
            ssm.delete_document(Name=name, Force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise
    return undo


def _wait_ended(ctx, ssm, execution_id: str) -> dict:
    deadline = time.monotonic() + min(240.0, (ctx.time_left() or 300.0) - 30.0)
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _ENDED:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"the run is still {run['AutomationExecutionStatus']!r} at the deadline")
        time.sleep(2)


def _stop_if_live(ssm, execution_id: str) -> None:
    status = ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
    if status not in _ENDED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An aws:loop iteration whose step fails with onFailure Continue is reported Failed for that
    iteration only; the other iterations, the loop step and the run itself end Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-loop.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-loop-")
    ssm.create_document(Name=name, Content=_runbook(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_drop_document(ssm, name))

    execution_id = ssm.start_automation_execution(DocumentName=name)["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_if_live(ssm, execution_id))
    run_record = _wait_ended(ctx, ssm, execution_id)
    assert run_record["AutomationExecutionStatus"] == "Success", (
        f"a failure the runbook continues past should leave the run Success, "
        f"got {run_record['AutomationExecutionStatus']!r}"
    )

    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id)
    steps = [s for page in pages for s in page["StepExecutions"]]
    top = {s["StepName"]: s["StepStatus"] for s in steps if not s.get("ParentStepDetails")}
    assert top == {"each": "Success", "after": "Success"}, f"top-level steps were {top!r}"

    inner = sorted(
        ((s["ParentStepDetails"]["Iteration"], s["ParentStepDetails"].get("IteratorValue"),
          s["StepName"], s["StepStatus"]) for s in steps if s.get("ParentStepDetails")),
    )
    assert [(i[1], i[2], i[3]) for i in inner] == [
        ("alpha", "handle", "Success"), ("beta", "handle", "Failed"), ("gamma", "handle", "Success"),
    ], f"loop iterations were {inner!r}"
    assert all(s["ParentStepDetails"]["StepName"] == "each" for s in steps if s.get("ParentStepDetails")), (
        "an iteration names a parent other than the loop step"
    )

    failed = ssm.describe_automation_step_executions(
        AutomationExecutionId=execution_id, Filters=[{"Key": "StepExecutionStatus", "Values": ["Failed"]}],
    )["StepExecutions"]
    assert [(s["StepName"], s["ParentStepDetails"].get("IteratorValue")) for s in failed] == [
        ("handle", "beta")], f"the Failed filter listed {failed!r}"
    assert "item beta is refused" in failed[0].get("FailureMessage", ""), (
        "the failed iteration's FailureMessage does not carry the script's own exception text"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
