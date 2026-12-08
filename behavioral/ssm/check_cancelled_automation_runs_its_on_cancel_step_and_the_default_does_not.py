"""cancelled-automation-runs-its-on-cancel-step-and-the-default-does-not."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-automation-runs-its-on-cancel-step-and-the-default-does-not"
GROUP = "automation-cancellation"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
          "CompletedWithFailure", "Exited"}
_MARK = (
    "def handler(events, context):\n"
    "    return {'reached': events['label']}\n"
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


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 60.0))


def _marker_step(name: str, label: str) -> dict:
    return {
        "name": name, "action": "aws:executeScript", "isEnd": True,
        "inputs": {"Runtime": "python3.11", "Handler": "handler", "Script": _MARK,
                   "InputPayload": {"label": label}},
        "outputs": [{"Name": "reached", "Selector": "$.Payload.reached", "Type": "String"}],
    }


def _runbook(with_on_cancel: bool) -> str:
    hold = {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT10M"},
            "nextStep": "afterHold"}
    if with_on_cancel:
        hold["onCancel"] = "step:onCancelled"
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "A long hold step followed by two marker steps",
        "mainSteps": [hold, _marker_step("afterHold", "after-hold"),
                      _marker_step("onCancelled", "cancel-path")],
    })


def _create_runbook(ctx, ssm, with_on_cancel: bool) -> str:
    name = ctx.unique_name("sim2real-behav-oncancel-")
    ssm.create_document(Name=name, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(with_on_cancel),
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return name
        assert status != "Failed", f"runbook {name!r} failed to become Active"
        assert time.monotonic() < deadline, f"runbook stayed {status!r}"
        time.sleep(2)


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _steps(execution: dict) -> dict:
    return {s["StepName"]: s for s in execution.get("StepExecutions", [])}


def _stop_and_wait(ctx, ssm, execution_id: str) -> None:
    """Cancel a run that is still going, then wait until it has ended."""
    if _execution(ssm, execution_id)["AutomationExecutionStatus"] not in _ENDED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    deadline = time.monotonic() + 45
    while True:
        if _execution(ssm, execution_id)["AutomationExecutionStatus"] in _ENDED:
            return
        assert time.monotonic() < deadline, f"execution {execution_id!r} never ended"
        time.sleep(2)


def _start(ctx, ssm, name: str) -> str:
    execution_id = ssm.start_automation_execution(DocumentName=name)["AutomationExecutionId"]
    assert len(execution_id) == 36 and execution_id.count("-") == 4, (
        f"StartAutomationExecution returned an id shaped {len(execution_id)} characters long"
    )
    ctx.on_cleanup(lambda e=execution_id: _stop_and_wait(ctx, ssm, e))
    return execution_id


def _wait_holding(ctx, ssm, execution_id: str) -> None:
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        hold = _steps(_execution(ssm, execution_id)).get("hold", {})
        if hold.get("StepStatus") == "InProgress":
            return
        assert hold.get("StepStatus") in (None, "Pending"), f"the hold step reached {hold!r}"
        assert time.monotonic() < deadline, f"the hold step never started: {hold!r}"
        time.sleep(2)


def _wait_ended(ctx, ssm, execution_id: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 240)
    while True:
        execution = _execution(ssm, execution_id)
        if execution["AutomationExecutionStatus"] in _ENDED:
            return execution
        assert time.monotonic() < deadline, (
            f"cancelled run still {execution['AutomationExecutionStatus']!r}"
        )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Cancelling a run inside a step whose onCancel names another step runs that step and ends
    Cancelled without reaching nextStep; the same runbook without onCancel runs neither.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    """
    ssm = ctx.client("ssm")
    routed = _create_runbook(ctx, ssm, with_on_cancel=True)
    plain = _create_runbook(ctx, ssm, with_on_cancel=False)

    routed_id = _start(ctx, ssm, routed)
    plain_id = _start(ctx, ssm, plain)
    _wait_holding(ctx, ssm, routed_id)
    _wait_holding(ctx, ssm, plain_id)
    ssm.stop_automation_execution(AutomationExecutionId=routed_id, Type="Cancel")
    ssm.stop_automation_execution(AutomationExecutionId=plain_id, Type="Cancel")

    routed_run = _wait_ended(ctx, ssm, routed_id)
    plain_run = _wait_ended(ctx, ssm, plain_id)

    assert routed_run["AutomationExecutionStatus"] == "Cancelled", (
        f"the run with onCancel ended {routed_run['AutomationExecutionStatus']!r}, "
        f"expected 'Cancelled'"
    )
    routed_steps = _steps(routed_run)
    handler = routed_steps.get("onCancelled", {})
    assert handler.get("StepStatus") == "Success", (
        f"the onCancel step ran as {handler.get('StepStatus')!r}; steps were "
        f"{ {n: s.get('StepStatus') for n, s in routed_steps.items()}!r}"
    )
    assert handler.get("Outputs", {}).get("reached") == ["cancel-path"], (
        f"the onCancel step output {handler.get('Outputs', {}).get('reached')!r}"
    )
    assert routed_steps["hold"]["StepStatus"] == "Cancelled", (
        f"the cancelled hold step reads {routed_steps['hold']['StepStatus']!r}"
    )
    assert routed_steps.get("afterHold", {}).get("StepStatus") in (None, "Pending"), (
        f"nextStep ran after a cancel: {routed_steps.get('afterHold')!r}"
    )

    assert plain_run["AutomationExecutionStatus"] == "Cancelled", (
        f"the run without onCancel ended {plain_run['AutomationExecutionStatus']!r}"
    )
    plain_steps = _steps(plain_run)
    ran = sorted(n for n in ("afterHold", "onCancelled")
                 if plain_steps.get(n, {}).get("StepStatus") not in (None, "Pending"))
    assert ran == [], f"without onCancel the cancel still ran steps {ran!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
