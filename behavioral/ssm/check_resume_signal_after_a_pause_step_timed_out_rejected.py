"""resume-signal-after-a-pause-step-timed-out-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-signal-after-a-pause-step-timed-out-rejected"
GROUP = "automation-signals"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled"}
_PAUSE_LIMIT_S = 10


def _runbook(pause_limit_s: int | None) -> str:
    """A pause awaiting Resume, then a one-second sleep; the pause optionally carries a timeout."""
    gate = {"name": "gate", "action": "aws:pause", "inputs": {}}
    if pause_limit_s is not None:
        gate["timeoutSeconds"] = pause_limit_s
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Pause until resumed, then sleep briefly.",
        "mainSteps": [
            gate,
            {"name": "after", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}, "isEnd": True},
        ],
    })


def _register_runbook(ctx, ssm, content: str) -> str:
    name = ctx.unique_name("sim2real-pause-rb-")
    ssm.create_document(
        Name=name, Content=content, DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def remove() -> None:
        try:
            ssm.delete_document(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    ctx.on_cleanup(remove)
    return name


def _start(ctx, ssm, document: str) -> str:
    run_id = ssm.start_automation_execution(DocumentName=document)["AutomationExecutionId"]

    def cancel() -> None:
        try:
            state = ssm.get_automation_execution(AutomationExecutionId=run_id)[
                "AutomationExecution"
            ]["AutomationExecutionStatus"]
            if state not in _ENDED:
                ssm.stop_automation_execution(AutomationExecutionId=run_id, Type="Cancel")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AutomationExecutionNotFoundException":
                raise

    ctx.on_cleanup(cancel)
    return run_id


def _read(ssm, run_id: str) -> tuple[str, dict[str, str]]:
    """The run's status and each step's status, both from GetAutomationExecution."""
    run = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
    steps = {s["StepName"]: s["StepStatus"] for s in run["StepExecutions"]}
    return run["AutomationExecutionStatus"], steps


def _await(ctx, ssm, run_id: str, wanted: set[str]) -> tuple[str, dict[str, str]]:
    """Poll the run until its status is one of ``wanted`` or an ended status."""
    left = ctx.time_left()
    budget_s = 180.0 if left is None else max(30.0, min(180.0, left - 60))
    deadline = time.monotonic() + budget_s
    while True:
        status, steps = _read(ssm, run_id)
        if status in wanted or status in _ENDED:
            return status, steps
        if time.monotonic() > deadline:
            raise AssertionError(
                f"run still {status!r} (steps {steps!r}) after {budget_s:.0f}s, "
                f"waiting for {sorted(wanted)!r}"
            )
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the signal was expected to be refused but was accepted: {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An aws:pause step past its timeoutSeconds ends TimedOut with its next step unrun, and a later
    Resume is refused; the same Resume to a twin pause with no timeout runs it to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-pause.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
    """
    ssm = ctx.client("ssm")
    bounded = _register_runbook(ctx, ssm, _runbook(_PAUSE_LIMIT_S))
    open_ended = _register_runbook(ctx, ssm, _runbook(None))

    control = _start(ctx, ssm, open_ended)
    expiring = _start(ctx, ssm, bounded)

    status, steps = _await(ctx, ssm, control, {"Waiting"})
    assert (status, steps) == ("Waiting", {"gate": "Waiting", "after": "Pending"}), (
        f"the pause with no timeout read {status!r} with steps {steps!r}, expected Waiting at its "
        "pause with the next step Pending"
    )

    status, steps = _await(ctx, ssm, expiring, set())
    assert status == "TimedOut", (
        f"a pause left unanswered past its {_PAUSE_LIMIT_S} s timeoutSeconds ended the run "
        f"{status!r}, expected 'TimedOut'"
    )
    assert steps == {"gate": "TimedOut", "after": "Pending"}, (
        f"StepExecutions of the timed-out run read {steps!r}, expected the pause TimedOut and the "
        "next step Pending"
    )

    code, message = _refusal(
        lambda: ssm.send_automation_signal(
            AutomationExecutionId=expiring, SignalType="Resume", Payload={"StepName": ["gate"]}
        )
    )
    assert code == "InvalidAutomationSignalException", (
        f"Resume to the timed-out run answered code {code!r}, expected "
        "'InvalidAutomationSignalException'"
    )
    assert message.startswith("Failed to process signal Resume, automation ") and message.endswith(
        " is in TimedOut status. Resume signal can only be sent to automations in Waiting status."
    ), f"Resume to the timed-out run answered message {message!r}"

    after = _read(ssm, expiring)
    assert after == ("TimedOut", {"gate": "TimedOut", "after": "Pending"}), (
        f"after the refused Resume the timed-out run read {after!r}; it must stay TimedOut with its "
        "next step never run"
    )

    ssm.send_automation_signal(
        AutomationExecutionId=control, SignalType="Resume", Payload={"StepName": ["gate"]}
    )
    status, steps = _await(ctx, ssm, control, set())
    assert (status, steps) == ("Success", {"gate": "Success", "after": "Success"}), (
        f"the resumed twin ended {status!r} with steps {steps!r}, expected Success for the run and "
        "both steps"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
