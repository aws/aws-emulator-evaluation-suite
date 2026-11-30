"""resume-signal-to-a-cancelled-paused-automation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-signal-to-a-cancelled-paused-automation-rejected"
GROUP = "automation"
SERVICES = ["ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled"}


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, *, budget_s, what):
    """Read until ``done(value)``; read first, then sleep at most 2 s between reads."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _runbook():
    """Hold at an aws:pause step, then write the String parameter named by Target."""
    return {
        "schemaVersion": "0.3",
        "description": "Pauses for a Resume signal, then writes one parameter.",
        "parameters": {"Target": {"type": "String"}},
        "mainSteps": [
            {"name": "holdForResume", "action": "aws:pause", "inputs": {}},
            {
                "name": "writeAfterResume",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": "{{Target}}",
                           "Value": "resumed", "Type": "String"},
                "isEnd": True,
            },
        ],
    }


def _status(ssm, execution_id):
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"]["AutomationExecutionStatus"]


def _stop_unless_done(ssm, execution_id):
    """Stop the execution if it is still running, then wait for a terminal status."""
    if _status(ssm, execution_id) not in _TERMINAL:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    _wait_for(lambda: _status(ssm, execution_id), lambda s: s in _TERMINAL, budget_s=60,
              what="stopped execution terminal")


def _parameter_value(ssm, name):
    """The parameter's value, or None when GetParameter answers ParameterNotFound."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _steps(ssm, execution_id):
    """Every step execution, in the order the runbook declares them."""
    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id
    )
    return [(s["StepName"], s["StepStatus"]) for page in pages for s in page["StepExecutions"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Resume signal to an automation cancelled while Waiting at aws:pause is refused, and its
    later step stays Pending with no effect; the same Resume on a Waiting twin runs that step.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendAutomationSignal.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-pause-rb-")
    stopped_target = "/" + ctx.unique_name("sim2real-pause-stopped-")
    twin_target = "/" + ctx.unique_name("sim2real-pause-twin-")

    ssm.create_document(
        Name=doc_name, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(_runbook()), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))
    _wait_for(lambda: ssm.describe_document(Name=doc_name)["Document"]["Status"],
              lambda s: s == "Active", budget_s=60, what="document Active")

    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=twin_target), "ParameterNotFound"))
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_parameter(Name=stopped_target), "ParameterNotFound")
    )

    stopped_id = ssm.start_automation_execution(
        DocumentName=doc_name, Parameters={"Target": [stopped_target]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_unless_done(ssm, stopped_id))
    assert _UUID.match(stopped_id), f"execution id has shape {len(stopped_id)} chars"
    twin_id = ssm.start_automation_execution(
        DocumentName=doc_name, Parameters={"Target": [twin_target]}
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_unless_done(ssm, twin_id))
    assert _UUID.match(twin_id), f"twin execution id has shape {len(twin_id)} chars"

    for execution_id in (stopped_id, twin_id):
        reached = _wait_for(lambda eid=execution_id: _status(ssm, eid),
                            lambda s: s == "Waiting" or s in _TERMINAL, budget_s=120,
                            what="execution Waiting at aws:pause")
        assert reached == "Waiting", f"execution held at aws:pause reports {reached!r}"

    # Break exactly one thing: the first execution is cancelled while it is Waiting.
    ssm.stop_automation_execution(AutomationExecutionId=stopped_id, Type="Cancel")
    cancelled = _wait_for(lambda: _status(ssm, stopped_id), lambda s: s in _TERMINAL,
                          budget_s=60, what="stopped execution terminal")
    assert cancelled == "Cancelled", f"a stopped Waiting execution ended {cancelled!r}"

    code, message = _refusal(lambda: ssm.send_automation_signal(
        AutomationExecutionId=stopped_id, SignalType="Resume",
        Payload={"StepName": ["holdForResume"]},
    ))
    assert code == "InvalidAutomationSignalException", f"Resume to a Cancelled execution: {code!r}"
    # The message names the refused execution; grade it with that id replaced by a placeholder.
    assert stopped_id in message, "the refusal message does not name the refused execution"
    assert message.replace(stopped_id, "<execution-id>") == (
        "Failed to process signal Resume, automation <execution-id> is in Cancelled status. "
        "Resume signal can only be sent to automations in Waiting status."
    ), f"refusal message was {message.replace(stopped_id, '<execution-id>')!r}"

    assert _status(ssm, stopped_id) == "Cancelled", (
        f"a refused Resume moved the execution to {_status(ssm, stopped_id)!r}"
    )
    stopped_steps = _steps(ssm, stopped_id)
    assert dict(stopped_steps).get("writeAfterResume") == "Pending", (
        f"the step after the cancelled pause must stay Pending; steps were {stopped_steps!r}"
    )
    assert _parameter_value(ssm, stopped_target) is None, (
        "the cancelled execution's post-pause step wrote its parameter"
    )

    # Positive control: the identical Resume on the twin that is still Waiting.
    ssm.send_automation_signal(
        AutomationExecutionId=twin_id, SignalType="Resume",
        Payload={"StepName": ["holdForResume"]},
    )
    twin_final = _wait_for(lambda: _status(ssm, twin_id), lambda s: s in _TERMINAL,
                           budget_s=120, what="resumed twin terminal")
    assert twin_final == "Success", f"the resumed twin ended {twin_final!r}"
    assert _steps(ssm, twin_id) == [("holdForResume", "Success"), ("writeAfterResume", "Success")], (
        f"resumed twin steps {_steps(ssm, twin_id)!r}"
    )
    assert _parameter_value(ssm, twin_target) == "resumed", (
        f"resumed twin wrote {_parameter_value(ssm, twin_target)!r} to its parameter"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
