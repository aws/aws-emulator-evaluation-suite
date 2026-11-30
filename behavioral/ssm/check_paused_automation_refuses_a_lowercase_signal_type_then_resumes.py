"""paused-automation-refuses-a-lowercase-signal-type-then-resumes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'paused-automation-refuses-a-lowercase-signal-type-then-resumes'
GROUP = 'automation-signals'
SERVICES = ['ssm']

_STEP = "waitForOperator"
_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
         "CompletedWithFailure", "Rejected"}
_SIGNALS = {"Approve", "Reject", "StartStep", "StopStep", "Resume", "Revoke"}
_ENUM_PREFIX = (
    # The message names the member but not the refused value.
    "1 validation error detected: Value at 'signalType' failed to satisfy "
    "constraint: Member must satisfy enum value set: "
)


def _time_left(ctx) -> float:
    """Seconds left in the run; 420.0 outside a runner's budget."""
    left = ctx.time_left()
    return 420.0 if left is None else left


def _runbook() -> str:
    """A one-step runbook that parks in Waiting until a Resume arrives (or 15 minutes pass)."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Parks on a pause step until resumed.",
        "mainSteps": [
            {"name": _STEP, "action": "aws:pause", "timeoutSeconds": 900, "inputs": {}},
        ],
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _poll_status(ctx, ssm, execution_id: str, wanted, what: str) -> dict:
    """Read the execution until its status is in ``wanted``; a terminal miss fails at once."""
    deadline = time.monotonic() + max(30.0, min(300.0, _time_left(ctx) - 60.0))
    while True:
        execution = _execution(ssm, execution_id)
        status = execution["AutomationExecutionStatus"]
        if status in wanted:
            return execution
        if status in _DONE:
            raise AssertionError(f"waiting for {what}, the execution ended {status!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"waiting for {what}, the execution was still {status!r}")
        time.sleep(2)


def _stop_and_settle(ctx, ssm, execution_id: str) -> None:
    status = _execution(ssm, execution_id)["AutomationExecutionStatus"]
    if status in _DONE:
        return
    ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 10.0))
    while True:
        if _execution(ssm, execution_id)["AutomationExecutionStatus"] in _DONE:
            return
        if time.monotonic() > deadline:
            raise AssertionError("the cancelled execution never reached a terminal status")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the signal was accepted, answering {result!r}")


def _step(execution: dict) -> dict:
    steps = [s for s in execution.get("StepExecutions", []) if s.get("StepName") == _STEP]
    assert len(steps) == 1, f"expected one {_STEP} step execution, saw {len(steps)}"
    return steps[0]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """SignalType is matched case-sensitively: 'resume' is refused and leaves a paused automation
    Waiting, while 'Resume' to the same execution lets the pause step finish and the run succeed.
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-behav-pause-")

    ssm.create_document(
        Name=doc_name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))

    execution_id = ssm.start_automation_execution(DocumentName=doc_name)["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, ssm, execution_id))

    _poll_status(ctx, ssm, execution_id, {"Waiting"}, "the pause step")

    code, message = _refusal(lambda: ssm.send_automation_signal(
        AutomationExecutionId=execution_id, SignalType="resume",
        Payload={"StepName": [_STEP]},
    ))
    # The order of the listed values is not documented, so they are compared as a set.
    listed = message[len(_ENUM_PREFIX):].strip("[]").split(", ")
    assert set(listed) == _SIGNALS and len(listed) == len(_SIGNALS), (
        f"the refusal listed the signal types {listed!r}"
    )
    expected = f"{_ENUM_PREFIX}[{', '.join(listed)}]"
    assert (code, message) == ("ValidationException", expected), (
        f"a lowercase signal type answered {(code, message)!r}"
    )

    held = _execution(ssm, execution_id)
    assert held["AutomationExecutionStatus"] == "Waiting", (
        f"after the refused signal the execution is {held['AutomationExecutionStatus']!r}"
    )
    assert _step(held)["StepStatus"] == "Waiting", (
        f"after the refused signal the pause step is {_step(held)['StepStatus']!r}"
    )

    ssm.send_automation_signal(
        AutomationExecutionId=execution_id, SignalType="Resume",
        Payload={"StepName": [_STEP]},
    )
    final = _poll_status(ctx, ssm, execution_id, _DONE, "the resumed run to finish")
    assert final["AutomationExecutionStatus"] == "Success", (
        f"the resumed execution ended {final['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    assert _step(final)["StepStatus"] == "Success", (
        f"the resumed pause step ended {_step(final)['StepStatus']!r}, expected 'Success'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
