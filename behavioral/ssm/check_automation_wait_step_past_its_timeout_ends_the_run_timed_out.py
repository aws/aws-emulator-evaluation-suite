"""automation-wait-step-past-its-timeout-ends-the-run-timed-out."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-wait-step-past-its-timeout-ends-the-run-timed-out"
GROUP = "automation-timeouts"
SERVICES = ["ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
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


def _runbook() -> str:
    """One critical wait on a parameter reaching 'ready', bounded by a 10 second step timeout."""
    return json.dumps({
        "schemaVersion": "0.3",
        "parameters": {"Watched": {"type": "String"}},
        "mainSteps": [{
            "name": "awaitReady",
            "action": "aws:waitForAwsResourceProperty",
            "timeoutSeconds": 10,
            "inputs": {
                "Service": "ssm", "Api": "GetParameter", "Name": "{{ Watched }}",
                "PropertySelector": "$.Parameter.Value", "DesiredValues": ["ready"],
            },
        }],
    })


def _cancel_unless_ended(ssm, execution_id: str, budget_s: float):
    """Cancel the run if it has not ended, then wait until it reports an ended status."""

    def undo() -> None:
        deadline = time.monotonic() + budget_s
        status = ssm.get_automation_execution(
            AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
        if status in _ENDED:
            return
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        while time.monotonic() < deadline:
            status = ssm.get_automation_execution(
                AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
            if status in _ENDED:
                return
            time.sleep(2)
        raise AssertionError(f"run still {status!r} after cancelling it")

    return undo


def _ended(ssm, ctx, execution_id: str) -> dict:
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 900.0) - 30)
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _ENDED:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {run['AutomationExecutionStatus']!r} at the deadline")
        time.sleep(2)


def _listed(ssm, filters: list) -> dict:
    """Every execution DescribeAutomationExecutions lists for ``filters``, id -> status."""
    found = {}
    for page in ssm.get_paginator("describe_automation_executions").paginate(Filters=filters):
        for meta in page["AutomationExecutionMetadataList"]:
            found[meta["AutomationExecutionId"]] = meta["AutomationExecutionStatus"]
    return found


def _listed_until(ssm, filters: list, want: dict, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _listed(ssm, filters)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


# timing:real-time — workflow: 10 s https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control",
      "timing:real-time")
def run(ctx) -> None:
    """A critical wait step that outlasts its timeoutSeconds ends the step and the run TimedOut,
    which DescribeAutomationExecutions reports, while the same runbook whose wait is met succeeds.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-handling-timeouts.html
    """
    ssm = ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    ready = ctx.unique_name("/sim2real-timeout/ready-")
    pending = ctx.unique_name("/sim2real-timeout/pending-")
    for name, value in ((ready, "ready"), (pending, "pending")):
        ssm.put_parameter(Name=name, Value=value, Type="String", Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    doc = ctx.unique_name("sim2real-timeout-rb-")
    ssm.create_document(Name=doc, Content=_runbook(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    met = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Watched": [ready]})["AutomationExecutionId"]
    ctx.on_cleanup(_cancel_unless_ended(ssm, met, 60))
    unmet = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Watched": [pending]})["AutomationExecutionId"]
    ctx.on_cleanup(_cancel_unless_ended(ssm, unmet, 60))

    met_run = _ended(ssm, ctx, met)
    unmet_run = _ended(ssm, ctx, unmet)
    assert met_run["AutomationExecutionStatus"] == "Success", (
        f"the run whose parameter already read 'ready' ended "
        f"{met_run['AutomationExecutionStatus']!r}, expected 'Success'"
    )
    assert unmet_run["AutomationExecutionStatus"] == "TimedOut", (
        f"the run whose parameter never read 'ready' ended "
        f"{unmet_run['AutomationExecutionStatus']!r}, expected 'TimedOut'"
    )

    steps = ssm.describe_automation_step_executions(AutomationExecutionId=unmet)["StepExecutions"]
    statuses = [(s["StepName"], s["StepStatus"]) for s in steps]
    assert statuses == [("awaitReady", "TimedOut")], (
        f"the timed-out run's steps were {statuses!r}, expected awaitReady TimedOut"
    )
    ran_s = (steps[0]["ExecutionEndTime"] - steps[0]["ExecutionStartTime"]).total_seconds()
    # elapsed-bound: the step's stated 10 s timeoutSeconds must run out before it times out
    assert ran_s >= 9, (
        f"the wait step reported TimedOut {ran_s:.1f}s after it started, before its 10 s timeout"
    )

    by_id = _listed_until(ssm, [{"Key": "ExecutionId", "Values": [unmet]}], {unmet: "TimedOut"}, 60)
    assert by_id == {unmet: "TimedOut"}, (
        f"DescribeAutomationExecutions by ExecutionId listed statuses {sorted(by_id.values())!r} "
        f"for {len(by_id)} run(s), expected one run TimedOut"
    )
    by_status = _listed_until(
        ssm,
        [{"Key": "DocumentNamePrefix", "Values": [doc]},
         {"Key": "ExecutionStatus", "Values": ["TimedOut"]}],
        {unmet: "TimedOut"}, 60,
    )
    assert by_status == {unmet: "TimedOut"}, (
        f"filtering this runbook's runs by ExecutionStatus TimedOut listed {len(by_status)} run(s) "
        f"(the met run included: {met in by_status}), expected only the timed-out run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
