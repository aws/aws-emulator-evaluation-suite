"""resume-signal-to-a-timed-out-automation-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-signal-to-a-timed-out-automation-rejected"
GROUP = "automation-timeouts"
SERVICES = ["ssm"]

_FINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
          "CompletedWithFailure", "Rejected", "Exited"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signal_refusal(fn) -> tuple[str, str]:
    """The (code, message) a signal is refused with; an accepted signal raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the signal was expected to be refused but was accepted: {reply!r}")


def _status(ssm, execution_id: str) -> str:
    return ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]


def _until(ssm, ctx, execution_id: str, stop: set) -> str:
    """Poll the run until its status is in ``stop``; raise at the deadline."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 900.0) - 30)
    while True:
        status = _status(ssm, execution_id)
        if status in stop:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} at the deadline, waiting for {sorted(stop)}")
        time.sleep(2)


def _cancel_if_live(ssm, execution_id: str):
    """Cancel the run unless it has ended, then wait for it to end."""

    def undo() -> None:
        if _status(ssm, execution_id) in _FINAL:
            return
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        for _ in range(30):
            if _status(ssm, execution_id) in _FINAL:
                return
            time.sleep(2)
        raise AssertionError("run did not end within 60 s of cancelling it")

    return undo


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Resume signal to a run that ended TimedOut is refused and the run stays TimedOut, while the
    same Resume to a twin run paused at its aws:pause step is accepted and lets it succeed.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendAutomationSignal.html
    """
    ssm = ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    ready = ctx.unique_name("/sim2real-signal/ready-")
    stuck = ctx.unique_name("/sim2real-signal/stuck-")
    for name, value in ((ready, "ready"), (stuck, "stuck")):
        ssm.put_parameter(Name=name, Value=value, Type="String", Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    doc = ctx.unique_name("sim2real-signal-rb-")
    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON", Tags=tag,
        Content=json.dumps({
            "schemaVersion": "0.3",
            "parameters": {"Gate": {"type": "String"}},
            "mainSteps": [
                {"name": "gateOpen", "action": "aws:waitForAwsResourceProperty",
                 "timeoutSeconds": 10,
                 "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{ Gate }}",
                            "PropertySelector": "$.Parameter.Value", "DesiredValues": ["ready"]}},
                {"name": "hold", "action": "aws:pause", "inputs": {}},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    paused = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Gate": [ready]})["AutomationExecutionId"]
    ctx.on_cleanup(_cancel_if_live(ssm, paused))
    expired = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Gate": [stuck]})["AutomationExecutionId"]
    ctx.on_cleanup(_cancel_if_live(ssm, expired))

    held = _until(ssm, ctx, paused, {"Waiting"} | _FINAL)
    assert held == "Waiting", f"the run whose gate was open reached {held!r}, expected 'Waiting'"
    ended = _until(ssm, ctx, expired, _FINAL)
    assert ended == "TimedOut", f"the run whose gate never opened ended {ended!r}, expected 'TimedOut'"

    ssm.send_automation_signal(AutomationExecutionId=paused, SignalType="Resume",
                              Payload={"StepName": ["hold"]})
    resumed = _until(ssm, ctx, paused, _FINAL)
    assert resumed == "Success", f"the resumed run ended {resumed!r}, expected 'Success'"

    got = _signal_refusal(lambda: ssm.send_automation_signal(
        AutomationExecutionId=expired, SignalType="Resume", Payload={"StepName": ["hold"]}))
    code, message = got
    assert code == "InvalidAutomationSignalException", (
        f"a Resume to the timed-out run was refused with code {code!r}, "
        "expected 'InvalidAutomationSignalException'"
    )
    assert message.startswith("Failed to process signal Resume, automation ") and message.endswith(
        " is in TimedOut status. Resume signal can only be sent to automations in Waiting status."
    ), f"a Resume to the timed-out run was refused with message {message!r}"
    after = _status(ssm, expired)
    assert after == "TimedOut", f"after the refused Resume the run reports {after!r}, expected 'TimedOut'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
