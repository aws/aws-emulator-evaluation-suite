"""describe-automation-step-executions-rejects-unissued-next-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-automation-step-executions-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["ssm"]

_FORGED = "sim2real-step-cursor-never-issued"
_STEPS = ("pauseOne", "pauseTwo", "pauseThree")
_TERMINAL = {"Success", "TimedOut", "Cancelled", "Failed", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected", "Exited"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _document() -> str:
    steps = [{"name": s, "action": "aws:sleep", "inputs": {"Duration": "PT1S"}} for s in _STEPS]
    return json.dumps({"schemaVersion": "0.3", "description": "Three short pauses.",
                       "mainSteps": steps})


def _status(ssm, execution_id: str) -> str:
    got = ssm.get_automation_execution(AutomationExecutionId=execution_id)
    return got["AutomationExecution"]["AutomationExecutionStatus"]


def _wait_terminal(ssm, execution_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(ssm, execution_id)
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"automation still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_and_settle(ssm, execution_id: str) -> None:
    """Stops the execution if it is still running and waits until it is terminal."""
    if _status(ssm, execution_id) not in _TERMINAL:
        try:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAutomationStatusUpdateException":
                raise
    _wait_terminal(ssm, execution_id, 120)


def _drop_document(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


def _walk_steps(ssm, execution_id: str) -> tuple[list[str], int]:
    """Step names across one-entry pages, and how many issued tokens were followed."""
    names: list[str] = []
    followed = 0
    kwargs = {"AutomationExecutionId": execution_id, "MaxResults": 1}
    for _ in range(10):
        page = ssm.describe_automation_step_executions(**kwargs)
        names.extend(s["StepName"] for s in page["StepExecutions"])
        token = page.get("NextToken")
        if not token:
            return names, followed
        kwargs["NextToken"] = token
        followed += 1
    raise AssertionError(f"three steps still paging after 10 pages: {names!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A finished automation's steps page one at a time in start order through issued tokens,
    and a NextToken the service never issued is refused with InvalidNextToken.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAutomationStepExecutions.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-steppage-")

    ssm.create_document(Name=doc, Content=_document(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=doc: _drop_document(ssm, n))

    execution_id = ssm.start_automation_execution(
        DocumentName=doc, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda e=execution_id: _stop_and_settle(ssm, e))

    status = _wait_terminal(ssm, execution_id, min(300.0, max(30.0, ctx.time_left() - 60)))
    assert status == "Success", f"three aws:sleep steps finished as {status!r}, expected Success"

    names, followed = _walk_steps(ssm, execution_id)
    assert names == list(_STEPS), f"one-entry pages listed steps {names!r}, expected {_STEPS!r}"
    assert followed == len(_STEPS) - 1, (
        f"followed {followed} issued tokens across 3 one-entry pages, expected 2"
    )

    got = _refusal(lambda: ssm.describe_automation_step_executions(
        AutomationExecutionId=execution_id, MaxResults=1, NextToken=_FORGED))
    # This operation sends InvalidNextToken with an empty message.
    assert got == ("InvalidNextToken", ""), (
        f"an unissued NextToken gave {got!r}"
    )

    whole = ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)
    statuses = [(s["StepName"], s["StepStatus"]) for s in whole["StepExecutions"]]
    assert statuses == [(s, "Success") for s in _STEPS], (
        f"an untokened read after the refusal listed {statuses!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
