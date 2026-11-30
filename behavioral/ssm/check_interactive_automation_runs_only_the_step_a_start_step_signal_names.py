"""interactive-automation-runs-only-the-step-a-start-step-signal-names."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interactive-automation-runs-only-the-step-a-start-step-signal-names"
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
    """Two steps, each writing the String parameter its document parameter names."""
    return {
        "schemaVersion": "0.3",
        "description": "Writes two parameters, one per step.",
        "parameters": {
            "FirstName": {"type": "String"},
            "SecondName": {"type": "String"},
        },
        "mainSteps": [
            {
                "name": "writeFirst",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": "{{FirstName}}",
                           "Value": "written-by-first", "Type": "String"},
            },
            {
                "name": "writeSecond",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": "{{SecondName}}",
                           "Value": "written-by-second", "Type": "String"},
                "isEnd": True,
            },
        ],
    }


def _stop_unless_done(ssm, execution_id):
    """Stop the execution if it is still running, then wait for a terminal status."""
    def status():
        return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"]

    if status() not in _TERMINAL:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    _wait_for(status, lambda s: s in _TERMINAL, budget_s=60, what="stopped execution terminal")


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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An Interactive automation waits for input and runs only the step a StartStep signal names,
    leaving the next unrun until it too is started; it waits after its last step until a
    StopAutomationExecution of Type Complete ends it in Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-working-executing-manually.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    doc_name = ctx.unique_name("sim2real-interactive-rb-")
    first = "/" + ctx.unique_name("sim2real-interactive-first-")
    second = "/" + ctx.unique_name("sim2real-interactive-second-")

    ssm.create_document(
        Name=doc_name, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(_runbook()), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))
    _wait_for(lambda: ssm.describe_document(Name=doc_name)["Document"]["Status"],
              lambda s: s == "Active", budget_s=60, what="document Active")

    # Each step writes one parameter; both are the check's own and are removed at the end.
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=second), "ParameterNotFound"))
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=first), "ParameterNotFound"))

    execution_id = ssm.start_automation_execution(
        DocumentName=doc_name, Mode="Interactive",
        Parameters={"FirstName": [first], "SecondName": [second]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda: _stop_unless_done(ssm, execution_id))
    assert _UUID.match(execution_id), f"execution id has shape {len(execution_id)} chars"

    def execution():
        return ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]

    started = _wait_for(
        execution,
        lambda e: e["AutomationExecutionStatus"] == "Waiting"
        or e["AutomationExecutionStatus"] in _TERMINAL,
        budget_s=90, what="interactive execution Waiting",
    )
    assert started["Mode"] == "Interactive", f"execution mode is {started.get('Mode')!r}"
    assert started["AutomationExecutionStatus"] == "Waiting", (
        "an Interactive automation with no step started must wait for input, got "
        f"{started['AutomationExecutionStatus']!r}"
    )
    assert _parameter_value(ssm, first) is None, "writeFirst ran before any StartStep signal"
    assert _parameter_value(ssm, second) is None, "writeSecond ran before any StartStep signal"

    ssm.send_automation_signal(AutomationExecutionId=execution_id, SignalType="StartStep",
                               Payload={"StepName": ["writeFirst"]})
    after_first = _wait_for(
        lambda: _steps(ssm, execution_id),
        lambda steps: dict(steps).get("writeFirst") in _TERMINAL,
        budget_s=120, what="writeFirst terminal",
    )
    # A step no StartStep signal has named is not yet listed as a step execution.
    assert after_first == [("writeFirst", "Success")], (
        f"after StartStep writeFirst the steps were {after_first!r}; only writeFirst may run"
    )
    assert _parameter_value(ssm, first) == "written-by-first", (
        f"writeFirst succeeded but {first!r} holds {_parameter_value(ssm, first)!r}"
    )
    assert _parameter_value(ssm, second) is None, (
        "writeSecond was never started yet its parameter exists"
    )
    paused = execution()["AutomationExecutionStatus"]
    assert paused == "Waiting", (
        f"with writeSecond not yet started the execution must wait for input, got {paused!r}"
    )

    first_view = execution()["StepExecutions"]
    assert [s.get("ValidNextSteps") for s in first_view] == [["writeSecond"]], (
        f"after writeFirst the only valid next step is writeSecond; got {first_view!r}"
    )

    ssm.send_automation_signal(AutomationExecutionId=execution_id, SignalType="StartStep",
                               Payload={"StepName": ["writeSecond"]})
    both = _wait_for(
        lambda: _steps(ssm, execution_id),
        lambda steps: dict(steps).get("writeSecond") in _TERMINAL,
        budget_s=120, what="writeSecond terminal",
    )
    assert both == [("writeFirst", "Success"), ("writeSecond", "Success")], (
        f"after StartStep writeSecond the steps were {both!r}"
    )
    assert _parameter_value(ssm, second) == "written-by-second", (
        f"writeSecond succeeded but {second!r} holds {_parameter_value(ssm, second)!r}"
    )
    # An Interactive execution keeps waiting for input after its last step until it is stopped.
    held = execution()["AutomationExecutionStatus"]
    assert held == "Waiting", f"after its isEnd step the Interactive execution reports {held!r}"

    ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Complete")
    final = _wait_for(execution, lambda e: e["AutomationExecutionStatus"] in _TERMINAL,
                      budget_s=60, what="completed execution terminal")
    assert final["AutomationExecutionStatus"] == "Success", (
        f"stopped with Type=Complete after both steps succeeded, the execution ended "
        f"{final['AutomationExecutionStatus']!r} / {final.get('FailureMessage')!r}"
    )
    assert _parameter_value(ssm, first) == "written-by-first", (
        f"completing the execution changed {first!r} to {_parameter_value(ssm, first)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
