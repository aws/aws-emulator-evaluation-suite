"""automation-continue-on-failure-succeeds-unless-the-step-is-marked-critical."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-continue-on-failure-succeeds-unless-the-step-is-marked-critical"
GROUP = "automation"
SERVICES = ["ssm"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_FINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure"}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _content(critical: bool | None) -> str:
    """A lookup of a missing parameter that continues on failure, then a write that must run."""
    lookup = {
        "name": "Lookup",
        "action": "aws:executeAwsApi",
        "onFailure": "Continue",
        "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{Missing}}"},
    }
    if critical is not None:
        lookup["isCritical"] = critical
    return json.dumps(
        {
            "schemaVersion": "0.3",
            "parameters": {"Missing": {"type": "String"}, "Marker": {"type": "String"}},
            "mainSteps": [
                lookup,
                {
                    "name": "Record",
                    "action": "aws:executeAwsApi",
                    "inputs": {
                        "Service": "ssm",
                        "Api": "PutParameter",
                        "Name": "{{Marker}}",
                        "Value": "reached",
                        "Type": "String",
                    },
                },
            ],
        }
    )


def _remove(fn, *gone: str) -> None:
    """Delete; only the resource's own not-found codes mean it was already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _poll(read, stop, about: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if stop(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{about} not seen within {budget_s:.0f}s; last {seen!r}")
        time.sleep(2)


def _register(ctx, ssm, critical: bool | None) -> str:
    name = ctx.unique_name("sim2real-behav-autocont-doc-")
    ssm.create_document(
        Name=name,
        Content=_content(critical),
        DocumentType="Automation",
        DocumentFormat="JSON",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda n=name: _remove(lambda: ssm.delete_document(Name=n), "InvalidDocument")
    )
    _poll(
        lambda: ssm.describe_document(Name=name)["Document"]["Status"],
        lambda s: s == "Active",
        "document Active",
        120.0,
    )
    return name


def _outcome(ctx, ssm, document: str, missing: str, marker: str) -> tuple[str, dict]:
    """(execution status, {step name: status}) once the run settles."""
    run_id = ssm.start_automation_execution(
        DocumentName=document, Parameters={"Missing": [missing], "Marker": [marker]}
    )["AutomationExecutionId"]
    status = _poll(
        lambda: ssm.get_automation_execution(AutomationExecutionId=run_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"],
        lambda s: s in _FINAL,
        f"settled status of {document}",
        min(240.0, _wait_budget(ctx, 60)),
    )
    steps = {}
    for page in ssm.get_paginator("describe_automation_step_executions").paginate(
        AutomationExecutionId=run_id
    ):
        steps.update({s["StepName"]: s["StepStatus"] for s in page["StepExecutions"]})
    return status, steps


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With onFailure Continue a failed step lets the next step run and defaults to non-critical.

    So the run ends Success; the same runbook with isCritical true still runs the next step but
    ends Failed. Each run's next step really writes its marker parameter.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    """
    ssm = ctx.client("ssm")
    missing = ctx.unique_name("sim2real-behav-autocont-missing-")
    lenient_mark = ctx.unique_name("sim2real-behav-autocont-lenient-")
    strict_mark = ctx.unique_name("sim2real-behav-autocont-strict-")
    for mark in (lenient_mark, strict_mark):
        # Written by the runbooks; removed even when an assertion fails before the end.
        ctx.on_cleanup(
            lambda m=mark: _remove(lambda: ssm.delete_parameter(Name=m), "ParameterNotFound")
        )

    lenient = _register(ctx, ssm, None)
    strict = _register(ctx, ssm, True)

    lenient_status, lenient_steps = _outcome(ctx, ssm, lenient, missing, lenient_mark)
    assert lenient_steps == {"Lookup": "Failed", "Record": "Success"}, (
        f"with onFailure Continue the steps ended {lenient_steps!r}"
    )
    assert lenient_status == "Success", (
        "a failed step that continues is non-critical by default, so the run must succeed; got "
        f"{lenient_status!r}"
    )
    lenient_value = ssm.get_parameter(Name=lenient_mark)["Parameter"]["Value"]
    assert lenient_value == "reached", f"the step after the failure wrote {lenient_value!r}"

    strict_status, strict_steps = _outcome(ctx, ssm, strict, missing, strict_mark)
    assert strict_steps == {"Lookup": "Failed", "Record": "Success"}, (
        f"with onFailure Continue and isCritical true the steps ended {strict_steps!r}"
    )
    assert strict_status == "Failed", (
        "a failed step marked isCritical true must fail the run even when it continues; got "
        f"{strict_status!r}"
    )
    strict_value = ssm.get_parameter(Name=strict_mark)["Parameter"]["Value"]
    assert strict_value == "reached", f"the step after the critical failure wrote {strict_value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
