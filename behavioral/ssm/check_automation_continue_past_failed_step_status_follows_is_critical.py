"""automation-continue-past-failed-step-status-follows-is-critical."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-continue-past-failed-step-status-follows-is-critical"
GROUP = "automation"
SERVICES = ["ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_AFTER = "sim2real-behav-written-after-the-failed-step"
_DONE = ("Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess", "CompletedWithFailure")


def _runbook(critical: bool) -> str:
    """A read that may be refused, continuing on failure into a write of Marker."""
    probe = {
        "name": "probeSource",
        "action": "aws:executeAwsApi",
        "onFailure": "Continue",
        "isCritical": critical,
        "nextStep": "recordMarker",
        "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{Source}}"},
    }
    record = {
        "name": "recordMarker",
        "action": "aws:executeAwsApi",
        "isEnd": True,
        "inputs": {
            "Service": "ssm",
            "Api": "PutParameter",
            "Name": "{{Marker}}",
            "Value": _AFTER,
            "Type": "String",
            "Overwrite": True,
        },
    }
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "description": "sim2real-behav: continue past a failed read into a write",
            "parameters": {
                "Source": {"type": "String", "description": "parameter to read"},
                "Marker": {"type": "String", "description": "parameter the last step writes"},
            },
            "mainSteps": [probe, record],
        }
    )


def _gone_ok(fn, code):
    """Run a delete; only ``code`` means the resource was already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _settle(ctx, ssm, execution_id):
    """Poll GetAutomationExecution until the run reaches a terminal status."""
    left = ctx.time_left()
    budget_s = 150.0 if left is None else max(5.0, min(150.0, left - 20.0))
    deadline = time.monotonic() + budget_s
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)
        run = run["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _DONE:
            return run
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"automation never reached a terminal status in {budget_s:.0f}s; "
                f"last {run['AutomationExecutionStatus']!r}"
            )
        time.sleep(2.0)


def _marker_value(ssm, name):
    """The marker parameter's value, or None when no step wrote it."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _drive(ctx, ssm, critical, source):
    """Run the runbook variant once; return its terminal execution and the marker's value."""
    doc = ctx.unique_name("sim2real-behav-continue-")
    ssm.create_document(
        Name=doc,
        Content=_runbook(critical),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=_MARK,
    )
    ctx.on_cleanup(lambda: _gone_ok(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    marker = "/" + ctx.unique_name("sim2real-behav-continue-marker-")
    # Registered before the run: the runbook's last step is what creates it.
    ctx.on_cleanup(lambda: _gone_ok(lambda: ssm.delete_parameter(Name=marker), "ParameterNotFound"))
    run_id = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Source": [source], "Marker": [marker]}
    )["AutomationExecutionId"]
    return _settle(ctx, ssm, run_id), _marker_value(ssm, marker)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A step failing with onFailure Continue hands off to its next step either way; the run then
    ends Success when the step is not critical and Failed when it is, never CompletedWithFailure.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")

    readable = "/" + ctx.unique_name("sim2real-behav-continue-source-")
    ssm.put_parameter(Name=readable, Value="present", Type="String", Tags=_MARK)
    ctx.on_cleanup(
        lambda: _gone_ok(lambda: ssm.delete_parameter(Name=readable), "ParameterNotFound")
    )
    # Never created: the probe step's GetParameter on it is refused.
    missing = "/" + ctx.unique_name("sim2real-behav-continue-missing-")

    # Control: with a readable source no step fails and the run ends Success.
    clean, clean_marker = _drive(ctx, ssm, True, readable)
    clean_steps = [(s["StepName"], s["StepStatus"]) for s in clean["StepExecutions"]]
    assert (clean["AutomationExecutionStatus"], clean_steps, clean_marker) == (
        "Success",
        [("probeSource", "Success"), ("recordMarker", "Success")],
        _AFTER,
    ), (
        f"with a readable source both steps succeed and the marker is written; got "
        f"{(clean['AutomationExecutionStatus'], clean_steps, clean_marker)!r}"
    )

    lenient, lenient_marker = _drive(ctx, ssm, False, missing)
    lenient_steps = [(s["StepName"], s["StepStatus"]) for s in lenient["StepExecutions"]]
    assert lenient_steps == [("probeSource", "Failed"), ("recordMarker", "Success")], (
        f"a non-critical refused step continues into the next step; got {lenient_steps!r}"
    )
    assert lenient_marker == _AFTER, (
        f"the step after the failure must have written the marker; GetParameter read "
        f"{lenient_marker!r}"
    )
    assert lenient["AutomationExecutionStatus"] == "Success", (
        f"a run whose only failure is a non-critical step ends Success; got "
        f"{lenient['AutomationExecutionStatus']!r} / {lenient.get('FailureMessage')!r}"
    )

    strict, strict_marker = _drive(ctx, ssm, True, missing)
    strict_steps = [(s["StepName"], s["StepStatus"]) for s in strict["StepExecutions"]]
    assert strict_steps == [("probeSource", "Failed"), ("recordMarker", "Success")], (
        f"a critical refused step with onFailure Continue still runs the next step; got "
        f"{strict_steps!r}"
    )
    assert strict_marker == _AFTER, (
        f"the step after the critical failure must have written the marker; GetParameter read "
        f"{strict_marker!r}"
    )
    assert strict["AutomationExecutionStatus"] == "Failed", (
        f"a run with a failed critical step ends Failed even after continuing; got "
        f"{strict['AutomationExecutionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
