"""interactive-start-step-out-of-order-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interactive-start-step-out-of-order-rejected"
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
    """Two ordered steps; each writes the String parameter its document parameter names."""
    step = {"action": "aws:executeAwsApi"}
    return {
        "schemaVersion": "0.3",
        "description": "Two ordered parameter writes.",
        "parameters": {"Early": {"type": "String"}, "Late": {"type": "String"}},
        "mainSteps": [
            dict(step, name="stepEarly", inputs={
                "Service": "ssm", "Api": "PutParameter", "Name": "{{Early}}",
                "Value": "early", "Type": "String"}),
            dict(step, name="stepLate", isEnd=True, inputs={
                "Service": "ssm", "Api": "PutParameter", "Name": "{{Late}}",
                "Value": "late", "Type": "String"}),
        ],
    }


def _parameter_value(ssm, name):
    """The parameter's value, or None when GetParameter answers ParameterNotFound."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _steps(ssm, execution_id):
    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id
    )
    return [(s["StepName"], s["StepStatus"]) for page in pages for s in page["StepExecutions"]]


def _status(ssm, execution_id):
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"]["AutomationExecutionStatus"]


def _stop_unless_done(ssm, execution_id):
    """Cancel the execution if it is still running, then wait for a terminal status."""
    if _status(ssm, execution_id) not in _TERMINAL:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    _wait_for(lambda: _status(ssm, execution_id), lambda s: s in _TERMINAL, budget_s=60,
              what="stopped execution terminal")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In an Interactive automation a StartStep naming a later step before the first has run is
    refused and runs nothing; StartStep of the first step, then of the later one, runs both.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-working-executing-manually.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-order-rb-")
    early = "/" + ctx.unique_name("sim2real-order-early-")
    late = "/" + ctx.unique_name("sim2real-order-late-")

    ssm.create_document(
        Name=doc_name, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(_runbook()), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))
    _wait_for(lambda: ssm.describe_document(Name=doc_name)["Document"]["Status"],
              lambda s: s == "Active", budget_s=60, what="document Active")
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=late), "ParameterNotFound"))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=early), "ParameterNotFound"))

    execution_id = ssm.start_automation_execution(
        DocumentName=doc_name, Mode="Interactive", Parameters={"Early": [early], "Late": [late]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_unless_done(ssm, execution_id))
    assert _UUID.match(execution_id), f"execution id has shape {len(execution_id)} chars"
    waiting = _wait_for(lambda: _status(ssm, execution_id),
                        lambda s: s == "Waiting" or s in _TERMINAL, budget_s=90,
                        what="interactive execution Waiting")
    assert waiting == "Waiting", f"a new Interactive execution reports {waiting!r}"

    code, message = _refusal(lambda: ssm.send_automation_signal(
        AutomationExecutionId=execution_id, SignalType="StartStep",
        Payload={"StepName": ["stepLate"]},
    ))
    assert code == "InvalidAutomationSignalException", f"out-of-order StartStep: {code!r}"
    assert message == (
        "Failed to process signal StartStep, cannot start step stepLate. The steps must be "
        "executed in the order defined in the document. You can only execute the document "
        "from the first step stepEarly."
    ), f"refusal message was {message!r}"
    assert _steps(ssm, execution_id) == [], (
        f"a refused StartStep left step executions {_steps(ssm, execution_id)!r}"
    )
    assert _parameter_value(ssm, late) is None, "the refused stepLate wrote its parameter"
    assert _status(ssm, execution_id) == "Waiting", (
        f"the refused signal moved the execution to {_status(ssm, execution_id)!r}"
    )

    # Positive control: the first step, then the identical StartStep of stepLate.
    for name in ("stepEarly", "stepLate"):
        ssm.send_automation_signal(AutomationExecutionId=execution_id, SignalType="StartStep",
                                   Payload={"StepName": [name]})
        _wait_for(lambda: _steps(ssm, execution_id),
                  lambda steps, n=name: dict(steps).get(n) in _TERMINAL,
                  budget_s=120, what=f"{name} terminal")
    assert _steps(ssm, execution_id) == [("stepEarly", "Success"), ("stepLate", "Success")], (
        f"in-order StartStep signals left steps {_steps(ssm, execution_id)!r}"
    )
    assert (_parameter_value(ssm, early), _parameter_value(ssm, late)) == ("early", "late"), (
        f"in-order steps wrote {(_parameter_value(ssm, early), _parameter_value(ssm, late))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
