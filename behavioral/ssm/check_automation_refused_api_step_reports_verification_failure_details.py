"""automation-refused-api-step-reports-verification-failure-details."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-refused-api-step-reports-verification-failure-details"
GROUP = "automation"
SERVICES = ["ssm"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_STORED = "sim2real-behav-lookup-target-value"
_DONE = ("Success", "Failed", "Cancelled", "TimedOut")
# The refused GetParameter's error, as Automation quotes it: ParameterNotFound has an empty message.
_CAUSE = "An error occurred (ParameterNotFound) when calling the GetParameter operation: "
_STEP_MESSAGE = (
    f"Step fails when it is Execute/Cancelling action. {_CAUSE}. "
    "Please refer to Automation Service Troubleshooting Guide for more diagnosis details."
)


def _runbook() -> str:
    """One aws:executeAwsApi step reading the parameter named by Lookup into a step output."""
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "description": "sim2real-behav: read one parameter through executeAwsApi",
            "parameters": {"Lookup": {"type": "String", "description": "parameter to read"}},
            "mainSteps": [
                {
                    "name": "fetchValue",
                    "action": "aws:executeAwsApi",
                    "isEnd": True,
                    "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{Lookup}}"},
                    "outputs": [
                        {"Name": "Found", "Selector": "$.Parameter.Value", "Type": "String"}
                    ],
                }
            ],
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


def _steps(ssm, execution_id, **extra):
    pages = ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=execution_id, **extra
    )
    return [step for page in pages for step in page["StepExecutions"]]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An executeAwsApi step whose call is refused fails the run, and its step execution reports a
    Verification failure at the Invocation stage quoting the refused call; a readable name succeeds.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")

    present = "/" + ctx.unique_name("sim2real-behav-lookup-")
    ssm.put_parameter(Name=present, Value=_STORED, Type="String", Tags=_MARK)
    ctx.on_cleanup(lambda: _gone_ok(lambda: ssm.delete_parameter(Name=present), "ParameterNotFound"))
    # Never created: the step's GetParameter on it is refused.
    absent = "/" + ctx.unique_name("sim2real-behav-lookup-none-")

    doc = ctx.unique_name("sim2real-behav-fetch-")
    ssm.create_document(
        Name=doc, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON", Tags=_MARK
    )
    ctx.on_cleanup(
        lambda: _gone_ok(lambda: ssm.delete_document(Name=doc), "InvalidDocument")
    )

    # Positive control: the same runbook on a readable parameter succeeds and projects its value.
    ok_id = ssm.start_automation_execution(DocumentName=doc, Parameters={"Lookup": [present]})[
        "AutomationExecutionId"
    ]
    ok_run = _settle(ctx, ssm, ok_id)
    assert ok_run["AutomationExecutionStatus"] == "Success", (
        f"the run on a readable parameter must end Success; got "
        f"{ok_run['AutomationExecutionStatus']!r} / {ok_run.get('FailureMessage')!r}"
    )
    ok_steps = _steps(ssm, ok_id)
    ok_outputs = [(s["StepName"], s["StepStatus"], s.get("Outputs")) for s in ok_steps]
    assert ok_outputs == [("fetchValue", "Success", {"Found": [_STORED]})], (
        f"the successful step must report Success with the stored value as its output; "
        f"got {ok_outputs!r}"
    )
    assert "FailureDetails" not in ok_steps[0], (
        f"a successful step carries no FailureDetails; got {ok_steps[0].get('FailureDetails')!r}"
    )

    bad_id = ssm.start_automation_execution(DocumentName=doc, Parameters={"Lookup": [absent]})[
        "AutomationExecutionId"
    ]
    bad_run = _settle(ctx, ssm, bad_id)
    assert bad_run["AutomationExecutionStatus"] == "Failed", (
        f"a run whose only step is refused must end Failed; got "
        f"{bad_run['AutomationExecutionStatus']!r}"
    )

    failed = _steps(ssm, bad_id, Filters=[{"Key": "StepExecutionStatus", "Values": ["Failed"]}])
    assert [s["StepName"] for s in failed] == ["fetchValue"], (
        f"the Failed filter must return exactly the refused step; got "
        f"{[(s['StepName'], s['StepStatus']) for s in failed]!r}"
    )
    step = failed[0]
    expected_details = {
        "FailureStage": "Invocation",
        "FailureType": "Verification",
        "Details": {"VerificationErrorMessage": [_CAUSE]},
    }
    assert step.get("FailureDetails") == expected_details, (
        f"the refused step must report FailureDetails {expected_details!r}; "
        f"got {step.get('FailureDetails')!r}"
    )
    assert step.get("FailureMessage") == _STEP_MESSAGE, (
        f"the refused step's FailureMessage must be {_STEP_MESSAGE!r}; "
        f"got {step.get('FailureMessage')!r}"
    )
    assert step.get("Outputs") == {}, (
        f"a refused step projects no output; got {step.get('Outputs')!r}"
    )

    # The control run holds no failed step: the filter selects by status, not by document.
    ok_failed = _steps(ssm, ok_id, Filters=[{"Key": "StepExecutionStatus", "Values": ["Failed"]}])
    assert ok_failed == [], (
        f"the successful run must list no Failed step; got "
        f"{[(s['StepName'], s['StepStatus']) for s in ok_failed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
