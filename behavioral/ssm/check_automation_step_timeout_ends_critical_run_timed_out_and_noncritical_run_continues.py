"""automation-step-timeout-ends-critical-run-timed-out-and-noncritical-run-continues."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-timeout-ends-critical-run-timed-out-and-noncritical-run-continues"
GROUP = "automation"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "Cancelled", "TimedOut"}


def _runbook(critical: bool) -> str:
    """A wait for a document status that never comes, bounded by timeoutSeconds, then a write."""
    hold = {
        "name": "outlast",
        "action": "aws:waitForAwsResourceProperty",
        "timeoutSeconds": 10,
        "inputs": {
            "Service": "ssm",
            "Api": "DescribeDocument",
            "Name": "{{Watched}}",
            "PropertySelector": "$.Document.Status",
            "DesiredValues": ["Failed"],
        },
    }
    if not critical:
        hold["onFailure"] = "Continue"
        hold["isCritical"] = False
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real timeout semantics runbook",
        "parameters": {"Marker": {"type": "String"}, "Watched": {"type": "String"}},
        "mainSteps": [
            hold,
            {
                "name": "afterwards",
                "action": "aws:executeAwsApi",
                "isEnd": True,
                "inputs": {
                    "Service": "ssm",
                    "Api": "PutParameter",
                    "Name": "{{Marker}}",
                    "Value": "afterwards-ran",
                    "Type": "String",
                },
            },
        ],
    })


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _make_runbook(ctx, ssm, critical: bool) -> str:
    name = ctx.unique_name("sim2real-tmo-doc-")
    ssm.create_document(
        Name=name, DocumentType="Automation", DocumentFormat="JSON",
        Content=_runbook(critical), Tags=[{"Key": "sim2real", "Value": "timeout"}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    _wait(lambda: ssm.describe_document(Name=name)["Document"]["Status"],
          lambda s: s == "Active", f"runbook {name} Active", 60)
    return name


def _stop_unless_done(ssm, execution_id: str):
    """Cancel an execution still running at teardown and wait until it is terminal."""
    def undo() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"]
        if status in _DONE:
            return
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _wait(lambda: ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"]["AutomationExecutionStatus"],
            lambda s: s in _DONE, "cancelled execution terminal", 60)

    return undo


def _parameter_code(ssm, name: str):
    try:
        got = ssm.get_parameter(Name=name)["Parameter"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"parameter {name!r} exists with value {got['Value']!r}")


def _marker_value(ssm, name: str):
    """The parameter's value, or None while the step that writes it has not run yet."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A step outliving timeoutSeconds ends TimedOut; by default the whole execution ends TimedOut and
    later steps never run, while isCritical false with onFailure Continue runs on to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    strict_marker = "/" + ctx.unique_name("sim2real-tmo-strict-")
    lenient_marker = "/" + ctx.unique_name("sim2real-tmo-lenient-")
    for marker in (strict_marker, lenient_marker):
        ctx.on_cleanup(_gone_ok(lambda m=marker: ssm.delete_parameter(Name=m),
                                "ParameterNotFound"))

    strict_doc = _make_runbook(ctx, ssm, critical=True)
    lenient_doc = _make_runbook(ctx, ssm, critical=False)

    runs = {}
    for label, doc, marker in (("strict", strict_doc, strict_marker),
                               ("lenient", lenient_doc, lenient_marker)):
        execution_id = ssm.start_automation_execution(
            DocumentName=doc, Parameters={"Marker": [marker], "Watched": [doc]},
        )["AutomationExecutionId"]
        ctx.on_cleanup(_stop_unless_done(ssm, execution_id))
        runs[label] = execution_id

    finals = {}
    for label, execution_id in runs.items():
        finals[label] = _wait(
            lambda e=execution_id: ssm.get_automation_execution(AutomationExecutionId=e)[
                "AutomationExecution"],
            lambda x: x["AutomationExecutionStatus"] in _DONE,
            f"{label} execution terminal", 80,
        )

    def steps(label):
        listed = ssm.describe_automation_step_executions(
            AutomationExecutionId=runs[label])["StepExecutions"]
        return {s["StepName"]: s["StepStatus"] for s in listed}

    strict = finals["strict"]
    assert strict["AutomationExecutionStatus"] == "TimedOut", (
        f"a critical step that outlives timeoutSeconds must end the execution TimedOut; got "
        f"{strict['AutomationExecutionStatus']!r} ({strict.get('FailureMessage')!r})"
    )
    strict_steps = steps("strict")
    assert strict_steps == {"outlast": "TimedOut", "afterwards": "Pending"}, (
        f"expected the timed-out step TimedOut and the next step never started (Pending); got "
        f"{strict_steps!r}"
    )
    code, message = _parameter_code(ssm, strict_marker)
    assert (code, message) == ("ParameterNotFound", ""), (
        f"the step after an aborting timeout must not run, so its parameter is absent; "
        f"reading it gave {(code, message)!r}"
    )

    lenient = finals["lenient"]
    assert lenient["AutomationExecutionStatus"] == "Success", (
        f"a non-critical step timing out with onFailure Continue must leave the execution Success; "
        f"got {lenient['AutomationExecutionStatus']!r} ({lenient.get('FailureMessage')!r})"
    )
    lenient_steps = steps("lenient")
    assert lenient_steps == {"outlast": "TimedOut", "afterwards": "Success"}, (
        f"expected the timed-out step TimedOut and the next step Success; got {lenient_steps!r}"
    )
    written = _wait(lambda: _marker_value(ssm, lenient_marker),
                    lambda v: v == "afterwards-ran", "marker written by the next step", 30)
    assert written == "afterwards-ran", f"marker holds {written!r}, expected 'afterwards-ran'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
