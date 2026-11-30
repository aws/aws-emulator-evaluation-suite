"""automation-loop-left-by-an-inner-branch-reports-exited."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-loop-left-by-an-inner-branch-reports-exited"
GROUP = "automation"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "Cancelled", "TimedOut"}
_ITEMS = ["alpha", "beta", "gamma"]

_RUNBOOK = json.dumps({
    "schemaVersion": "0.3",
    "description": "sim2real for-each loop with an early way out",
    "parameters": {"Prefix": {"type": "String"}, "LeaveAfter": {"type": "String"}},
    "mainSteps": [
        {
            "name": "visit",
            "action": "aws:loop",
            "inputs": {
                "Iterators": _ITEMS,
                "Steps": [
                    {
                        "name": "record",
                        "action": "aws:executeAwsApi",
                        "inputs": {
                            "Service": "ssm",
                            "Api": "PutParameter",
                            "Name": "{{Prefix}}-{{visit.CurrentIteratorValue}}",
                            "Value": "{{visit.CurrentIteratorValue}}",
                            "Type": "String",
                        },
                    },
                    {
                        "name": "decide",
                        "action": "aws:branch",
                        "inputs": {
                            "Choices": [{
                                "NextStep": "wrapup",
                                "Variable": "{{visit.CurrentIteratorValue}}",
                                "StringEquals": "{{LeaveAfter}}",
                            }],
                            "Default": "idle",
                        },
                    },
                    {"name": "idle", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
                ],
            },
        },
        {
            "name": "wrapup",
            "action": "aws:executeAwsApi",
            "isEnd": True,
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{Prefix}}-wrapup",
                "Value": "reached",
                "Type": "String",
            },
        },
    ],
})


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _stop_unless_done(ssm, execution_id: str):
    """Cancel an execution still running at teardown and wait until it is terminal."""
    def undo() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"]
        if status in _DONE:
            return
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _wait(lambda: ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"],
            lambda s: s in _DONE, "cancelled execution terminal", 60)

    return undo


def _values(ssm, prefix: str) -> dict:
    """The value of every per-item and wrap-up parameter under prefix; absent ones map to None."""
    out = {}
    for suffix in _ITEMS + ["wrapup"]:
        try:
            out[suffix] = ssm.get_parameter(Name=f"{prefix}-{suffix}")["Parameter"]["Value"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
            out[suffix] = None
    return out


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A for-each aws:loop whose inner branch jumps to a step outside the loop ends Exited, skips the
    remaining items and resumes at that step; the same loop with no jump visits every item, Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-loop.html
    """
    ssm = ctx.client("ssm")
    early = "/" + ctx.unique_name("sim2real-loop-early-")
    full = "/" + ctx.unique_name("sim2real-loop-full-")
    for prefix in (early, full):
        for suffix in _ITEMS + ["wrapup"]:
            ctx.on_cleanup(_gone_ok(lambda n=f"{prefix}-{suffix}": ssm.delete_parameter(Name=n),
                                    "ParameterNotFound"))

    doc = ctx.unique_name("sim2real-loop-doc-")
    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_RUNBOOK, Tags=[{"Key": "sim2real", "Value": "loop"}])
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    _wait(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
          lambda s: s == "Active", "runbook Active", 60)

    runs = {}
    for prefix, leave_after in ((early, "beta"), (full, "none-of-them")):
        execution_id = ssm.start_automation_execution(
            DocumentName=doc, Parameters={"Prefix": [prefix], "LeaveAfter": [leave_after]},
        )["AutomationExecutionId"]
        ctx.on_cleanup(_stop_unless_done(ssm, execution_id))
        runs[prefix] = execution_id

    outcome = {}
    for prefix, execution_id in runs.items():
        final = _wait(
            lambda e=execution_id: ssm.get_automation_execution(AutomationExecutionId=e)[
                "AutomationExecution"],
            lambda x: x["AutomationExecutionStatus"] in _DONE, "execution terminal", 150,
        )
        listed = ssm.describe_automation_step_executions(
            AutomationExecutionId=execution_id)["StepExecutions"]
        top = {s["StepName"]: s["StepStatus"] for s in listed if s["StepName"] in ("visit", "wrapup")}
        outcome[prefix] = (final["AutomationExecutionStatus"], top, _values(ssm, prefix))

    status, top, written = outcome[full]
    assert status == "Success", f"the loop with no early jump must reach Success; got {status!r}"
    assert top == {"visit": "Success", "wrapup": "Success"}, (
        f"a loop that visits every item reports Success, then the next step runs; got {top!r}"
    )
    assert written == {"alpha": "alpha", "beta": "beta", "gamma": "gamma", "wrapup": "reached"}, (
        f"every item must be recorded with its own iterator value; got {written!r}"
    )

    status, top, written = outcome[early]
    assert status == "Success", (
        f"leaving the loop for an outside step is not a failure, so the run ends Success; got "
        f"{status!r}"
    )
    assert top == {"visit": "Exited", "wrapup": "Success"}, (
        f"a loop left through an inner step's jump reports Exited and the target step runs; got "
        f"{top!r}"
    )
    assert written == {"alpha": "alpha", "beta": "beta", "gamma": None, "wrapup": "reached"}, (
        f"items up to the jump are recorded, the item after it never is; got {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
