"""automation-api-step-failure-reports-the-api-error-and-skips-later-steps."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-api-step-failure-reports-the-api-error-and-skips-later-steps"
GROUP = "automation"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure"}
_PAYLOAD = "copied-by-the-runbook"


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _runbook() -> str:
    """Two steps: read one parameter through the API, then copy its value into another."""
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "parameters": {
                "SourceName": {"type": "String"},
                "CopyName": {"type": "String"},
            },
            "mainSteps": [
                {
                    "name": "FetchSource",
                    "action": "aws:executeAwsApi",
                    "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{SourceName}}"},
                    "outputs": [
                        {
                            "Name": "Value",
                            "Selector": "$.Parameter.Value",
                            "Type": "String",
                        }
                    ],
                },
                {
                    "name": "WriteCopy",
                    "action": "aws:executeAwsApi",
                    "inputs": {
                        "Service": "ssm",
                        "Api": "PutParameter",
                        "Name": "{{CopyName}}",
                        "Value": "{{FetchSource.Value}}",
                        "Type": "String",
                    },
                },
            ],
        }
    )


def _drop(fn, *gone: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refused call; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _execute(ctx, ssm, runbook: str, source: str, copy: str) -> tuple[dict, dict]:
    """Start the runbook, wait for its terminal status, return (execution, steps by name)."""
    started = ssm.start_automation_execution(
        DocumentName=runbook, Parameters={"SourceName": [source], "CopyName": [copy]}
    )
    run_id = started["AutomationExecutionId"]
    final = _wait(
        lambda: ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"],
        lambda e: e["AutomationExecutionStatus"] in _DONE,
        f"terminal status of the run reading {source}",
        min(240.0, _wait_budget(ctx, 60)),
    )
    steps = {}
    for page in ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=run_id
    ):
        for step in page["StepExecutions"]:
            steps[step["StepName"]] = step
    return final, steps


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A runbook API step whose call is refused fails with that API's error code and message.

    The step reports Invocation/Verification details, Abort leaves the next step Pending,
    and its write never lands, while the same runbook copies the value when the source exists.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    """
    ssm = ctx.client("ssm")
    source = ctx.unique_name("sim2real-behav-autofail-src-")
    absent_source = ctx.unique_name("sim2real-behav-autofail-nosrc-")
    good_copy = ctx.unique_name("sim2real-behav-autofail-copy-")
    blocked_copy = ctx.unique_name("sim2real-behav-autofail-blocked-")
    runbook = ctx.unique_name("sim2real-behav-autofail-doc-")

    ssm.put_parameter(Name=source, Value=_PAYLOAD, Type="String", Tags=_LABEL)
    ctx.on_cleanup(lambda: _drop(lambda: ssm.delete_parameter(Name=source), "ParameterNotFound"))
    # The runbook writes these; registered before any run so a failed assert still removes them.
    ctx.on_cleanup(
        lambda: _drop(lambda: ssm.delete_parameter(Name=good_copy), "ParameterNotFound")
    )
    ctx.on_cleanup(
        lambda: _drop(lambda: ssm.delete_parameter(Name=blocked_copy), "ParameterNotFound")
    )

    ssm.create_document(
        Name=runbook,
        Content=_runbook(),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=_LABEL,
    )
    ctx.on_cleanup(
        lambda: _drop(lambda: ssm.delete_document(Name=runbook), "InvalidDocument")
    )
    _wait(
        lambda: ssm.describe_document(Name=runbook)["Document"]["Status"],
        lambda s: s == "Active",
        "runbook Active",
        120.0,
    )

    # Positive control: the source exists, so both steps succeed and the copy lands.
    ok_run, ok_steps = _execute(ctx, ssm, runbook, source, good_copy)
    assert ok_run["AutomationExecutionStatus"] == "Success", (
        f"the run with an existing source ended {ok_run['AutomationExecutionStatus']!r}: "
        f"{ok_run.get('FailureMessage')!r}"
    )
    assert [ok_steps[n]["StepStatus"] for n in ("FetchSource", "WriteCopy")] == [
        "Success",
        "Success",
    ], f"control run step statuses were {[(n, s['StepStatus']) for n, s in ok_steps.items()]!r}"
    copied = ssm.get_parameter(Name=good_copy)["Parameter"]["Value"]
    assert copied == _PAYLOAD, f"the control run copied {copied!r}, expected {_PAYLOAD!r}"

    # Break one thing: the source parameter does not exist.
    bad_run, bad_steps = _execute(ctx, ssm, runbook, absent_source, blocked_copy)
    assert bad_run["AutomationExecutionStatus"] == "Failed", (
        f"a run whose API step is refused ended {bad_run['AutomationExecutionStatus']!r}"
    )
    fetch = bad_steps["FetchSource"]
    assert fetch["StepStatus"] == "Failed", (
        f"the refused API step reported {fetch['StepStatus']!r}, expected 'Failed'"
    )
    api_error = "An error occurred (ParameterNotFound) when calling the GetParameter operation: "
    details = fetch.get("FailureDetails")
    assert details == {
        "FailureStage": "Invocation",
        "FailureType": "Verification",
        "Details": {"VerificationErrorMessage": [api_error]},
    }, f"the refused API step reported FailureDetails {details!r}"
    failure_message = fetch.get("FailureMessage") or ""
    assert api_error in failure_message, (
        f"the step FailureMessage {failure_message!r} does not carry the API error {api_error!r}"
    )
    assert bad_run.get("FailureMessage") == failure_message, (
        "the execution FailureMessage must be the failed step's: execution "
        f"{bad_run.get('FailureMessage')!r}, step {failure_message!r}"
    )
    write = bad_steps["WriteCopy"]
    assert write["StepStatus"] == "Pending", (
        f"after an Abort the next step reported {write['StepStatus']!r}, expected 'Pending'"
    )
    assert write.get("Outputs") is None and write.get("FailureDetails") is None, (
        f"the never-run step carries outputs or failure details: {write!r}"
    )
    assert _refusal(lambda: ssm.get_parameter(Name=blocked_copy)) == ("ParameterNotFound", ""), (
        f"the aborted run must not have written {blocked_copy}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
