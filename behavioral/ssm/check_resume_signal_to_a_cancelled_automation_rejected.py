"""resume-signal-to-a-cancelled-automation-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-signal-to-a-cancelled-automation-rejected"
GROUP = "automation"
SERVICES = ["ssm"]

_DONE = ("Success", "Failed", "Cancelled", "TimedOut")

# The runbook waits at a pause for a Resume signal, then writes a String parameter.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "sim2real runbook: wait for Resume, then write a marker",
    "parameters": {"Marker": {"type": "String", "description": "parameter written on resume"}},
    "mainSteps": [
        {"name": "awaitResume", "action": "aws:pause", "inputs": {}},
        {
            "name": "putMarker",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{ Marker }}",
                "Value": "resumed",
                "Type": "String",
            },
        },
    ],
}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the signal was expected to be refused but was accepted: {result!r}")


def _status_of(ssm, execution_id):
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"
    ]["AutomationExecutionStatus"]


def _await(ssm, execution_id, wanted, budget_s):
    """Read the status until it is one of ``wanted``; fail at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _status_of(ssm, execution_id)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {status!r} after {budget_s:.0f}s, waiting for {wanted!r}"
            )
        time.sleep(2)


def _marker(ssm, name):
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _steps(ssm, execution_id):
    return {
        s["StepName"]: s["StepStatus"]
        for s in ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
            "StepExecutions"
        ]
    }


def _end(ssm, execution_id):
    """Cancel the execution if it is still open and wait until it has finished."""
    try:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AutomationExecutionNotFoundException":
            raise
        return
    _await(ssm, execution_id, _DONE, 180)


def _undo(fn, *gone):
    """A cleanup running ``fn`` where only the named not-found codes are swallowed."""

    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Resume signal to an automation cancelled at its pause is refused, and its next step stays
    Pending and unrun; the same Resume to a twin still paused runs that step to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-behav-resume-")
    cancelled_marker = "/" + ctx.unique_name("sim2real-behav-cancelled-")
    live_marker = "/" + ctx.unique_name("sim2real-behav-live-")

    ssm.create_document(
        Name=doc_name,
        Content=json.dumps(_RUNBOOK),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))
    for name in (cancelled_marker, live_marker):
        ctx.on_cleanup(_undo(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    executions = {}
    for marker in (cancelled_marker, live_marker):
        eid = ssm.start_automation_execution(
            DocumentName=doc_name, Parameters={"Marker": [marker]}
        )["AutomationExecutionId"]
        ctx.on_cleanup(lambda e=eid: _end(ssm, e))
        executions[marker] = eid
    doomed, live = executions[cancelled_marker], executions[live_marker]

    budget = min(150.0, _wait_budget(ctx, 90))
    for eid in (doomed, live):
        status = _await(ssm, eid, ("Waiting",) + _DONE, budget)
        assert status == "Waiting", f"an execution at aws:pause reads {status!r}, not 'Waiting'"

    ssm.stop_automation_execution(AutomationExecutionId=doomed, Type="Cancel")
    final = _await(ssm, doomed, _DONE, budget)
    assert final == "Cancelled", f"the stopped execution ended {final!r}, expected 'Cancelled'"

    got = _refusal(
        lambda: ssm.send_automation_signal(
            AutomationExecutionId=doomed, SignalType="Resume", Payload={"StepName": ["awaitResume"]}
        )
    )
    code, message = got
    assert code == "InvalidAutomationSignalException", (
        f"Resume to a cancelled execution answered code {code!r}"
    )
    assert message.startswith("Failed to process signal Resume, automation ") and message.endswith(
        " is in Cancelled status. Resume signal can only be sent to automations in Waiting status."
    ), f"Resume to a cancelled execution answered message {message!r}"

    after = (_status_of(ssm, doomed), _steps(ssm, doomed), _marker(ssm, cancelled_marker))
    assert after == ("Cancelled", {"awaitResume": "Cancelled", "putMarker": "Pending"}, None), (
        f"after the refused Resume the execution, steps and marker were {after!r}"
    )

    ssm.send_automation_signal(
        AutomationExecutionId=live, SignalType="Resume", Payload={"StepName": ["awaitResume"]}
    )
    finished = _await(ssm, live, _DONE, budget)
    assert finished == "Success", f"the resumed twin ended {finished!r}, expected 'Success'"
    written = _marker(ssm, live_marker)
    assert written == "resumed", f"the resumed twin's next step left its marker as {written!r}"
    live_steps = _steps(ssm, live)
    assert live_steps == {"awaitResume": "Success", "putMarker": "Success"}, (
        f"the resumed twin's steps were {live_steps!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
