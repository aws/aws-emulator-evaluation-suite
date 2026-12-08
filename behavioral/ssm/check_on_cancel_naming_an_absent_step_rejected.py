"""on-cancel-naming-an-absent-step-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-cancel-naming-an-absent-step-rejected"
GROUP = "automation-cancellation"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
          "CompletedWithFailure", "Exited"}
_MARK = (
    "def handler(events, context):\n"
    "    return {'reached': 'cancel-path'}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _runbook(on_cancel: str) -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "A hold step whose cancellation routes to a named step",
        "mainSteps": [
            {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT10M"},
             "onCancel": on_cancel, "isEnd": True},
            {"name": "onCancelled", "action": "aws:executeScript", "isEnd": True,
             "inputs": {"Runtime": "python3.11", "Handler": "handler", "Script": _MARK},
             "outputs": [{"Name": "reached", "Selector": "$.Payload.reached", "Type": "String"}]},
        ],
    })


def _create(ssm, name: str, content: str) -> dict:
    return ssm.create_document(Name=name, DocumentType="Automation", DocumentFormat="JSON",
                               Content=content, Tags=[{"Key": "sim2real", "Value": CHECK}])


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _stop_and_wait(ssm, execution_id: str) -> None:
    """Cancel a run that is still going, then wait until it has ended."""
    if _execution(ssm, execution_id)["AutomationExecutionStatus"] not in _ENDED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    deadline = time.monotonic() + 45
    while True:
        if _execution(ssm, execution_id)["AutomationExecutionStatus"] in _ENDED:
            return
        assert time.monotonic() < deadline, f"execution {execution_id!r} never ended"
        time.sleep(2)


def _poll(ctx, read, done, what: str, cap_s: float):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what}: last read {value!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateDocument refuses an onCancel naming a step the runbook lacks; the same runbook naming
    its own step is created, and cancelling a run inside the hold step runs that step.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    """
    ssm = ctx.client("ssm")
    refused = ctx.unique_name("sim2real-behav-oncancel-bad-")
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=refused), "InvalidDocument"))

    absent = "onCancelledLater"
    got = _refusal(lambda: _create(ssm, refused, _runbook(f"step:{absent}")))
    expected = ("InvalidDocumentContent", f'Unknown step name: "{absent}" in onCancel')
    assert got == expected, f"onCancel naming an absent step gave {got!r}, expected {expected!r}"
    gone_code, gone_message = _refusal(lambda: ssm.describe_document(Name=refused))
    gone = (gone_code, gone_message.replace(refused, "<name>"))
    assert gone == ("InvalidDocument", "Document with name <name> does not exist."), (
        f"reading the refused runbook gave {gone!r} with the document name masked"
    )

    legal = ctx.unique_name("sim2real-behav-oncancel-ok-")
    _create(ssm, legal, _runbook("step:onCancelled"))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=legal), "InvalidDocument"))
    _poll(ctx, lambda: ssm.describe_document(Name=legal)["Document"]["Status"],
          lambda s: s in ("Active", "Failed"), "the legal runbook never became Active", 120)

    execution_id = ssm.start_automation_execution(DocumentName=legal)["AutomationExecutionId"]
    assert len(execution_id) == 36 and execution_id.count("-") == 4, (
        f"StartAutomationExecution returned an id {len(execution_id)} characters long"
    )
    ctx.on_cleanup(lambda: _stop_and_wait(ssm, execution_id))

    def hold_status() -> str | None:
        steps = {s["StepName"]: s for s in _execution(ssm, execution_id).get("StepExecutions", [])}
        return steps.get("hold", {}).get("StepStatus")

    _poll(ctx, hold_status, lambda s: s not in (None, "Pending"), "the hold step never started", 180)
    ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    ended = _poll(ctx, lambda: _execution(ssm, execution_id),
                  lambda e: e["AutomationExecutionStatus"] in _ENDED,
                  "the cancelled run never ended", 240)
    steps = {s["StepName"]: s for s in ended.get("StepExecutions", [])}
    handler = steps.get("onCancelled", {})
    assert (ended["AutomationExecutionStatus"], handler.get("StepStatus"),
            handler.get("Outputs", {}).get("reached")) == ("Cancelled", "Success", ["cancel-path"]), (
        f"the legal runbook ended {ended['AutomationExecutionStatus']!r} with its onCancel step "
        f"{handler.get('StepStatus')!r} output {handler.get('Outputs', {}).get('reached')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
