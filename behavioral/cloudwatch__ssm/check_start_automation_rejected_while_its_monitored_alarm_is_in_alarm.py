"""start-automation-rejected-while-its-monitored-alarm-is-in-alarm."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-automation-rejected-while-its-monitored-alarm-is-in-alarm"
GROUP = "automation-alarm"
SERVICES = ["cloudwatch", "ssm"]

_WAIT_BUDGET_S = 120.0
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "A single short pause.",
    "mainSteps": [{"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}
_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx) -> float:
    left = ctx.time_left()
    return _WAIT_BUDGET_S if left is None else min(_WAIT_BUDGET_S, max(5.0, left - 30.0))


def _alarm_state(ctx, cw, name: str, want: str) -> None:
    deadline = time.monotonic() + _budget(ctx)
    while True:
        state = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["StateValue"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"alarm state stayed {state!r}, waited for {want!r}")
        time.sleep(2)


def _finished(ctx, ssm, execution_id: str) -> dict:
    """The execution once it reaches a terminal status, polled within the budget."""
    deadline = time.monotonic() + _budget(ctx)
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _TERMINAL:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"automation still {run['AutomationExecutionStatus']!r}")
        time.sleep(2)


def _stop(ctx, ssm, execution_id: str):
    """Cancel the execution unless it already finished, then wait until it has."""

    def undo() -> None:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
            _finished(ctx, ssm, execution_id)

    return undo


def _executions_of(ssm, runbook: str) -> set[str]:
    ids: set[str] = set()
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [runbook]}]
    )
    for page in pages:
        ids.update(m["AutomationExecutionId"] for m in page["AutomationExecutionMetadataList"]
                   if m["DocumentName"] == runbook)
    return ids


def _start(ctx, ssm, runbook: str, alarm: str) -> str:
    execution_id = ssm.start_automation_execution(
        DocumentName=runbook, AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(_stop(ctx, ssm, execution_id))
    return execution_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartAutomationExecution is refused while the CloudWatch alarm it monitors is in ALARM, and
    no execution is made; the same call runs to Success before the alarm fires and after it clears.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-cw-alarm-monitoring.html
    """
    cw = ctx.client("cloudwatch")
    ssm = ctx.client("ssm")
    alarm = ctx.unique_name("sim2real-xsvc-alarm-")
    runbook = ctx.unique_name("sim2real-xsvc-runbook-")

    # Missing data keeps the alarm in whatever state it was last set to.
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/AutomationGate", MetricName=alarm, Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=1.0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))
    ssm.create_document(Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
                        Content=json.dumps(_RUNBOOK), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    before = _finished(ctx, ssm, _start(ctx, ssm, runbook, alarm))
    assert (before["AutomationExecutionStatus"], before.get("TriggeredAlarms")) == ("Success", None), (
        f"with the alarm not yet in ALARM the run ended {before['AutomationExecutionStatus']!r}, "
        f"triggered alarms {before.get('TriggeredAlarms')!r}"
    )

    cw.set_alarm_state(AlarmName=alarm, StateValue="ALARM", StateReason="Raised to gate the runbook.")
    _alarm_state(ctx, cw, alarm, "ALARM")
    got = _refusal(lambda: _start(ctx, ssm, runbook, alarm))
    assert got == (
        "InvalidAutomationExecutionParametersException",
        f"The following Cloudwatch alarm(s) were not in a compliant state: {alarm} in state: ALARM",
    ), f"starting while the monitored alarm is in ALARM answered {got!r}"
    runs = _executions_of(ssm, runbook)
    assert runs == {before["AutomationExecutionId"]}, (
        f"the runbook has {len(runs)} executions after the refusal, expected only the first"
    )

    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="Cleared to release the runbook.")
    _alarm_state(ctx, cw, alarm, "OK")
    after = _finished(ctx, ssm, _start(ctx, ssm, runbook, alarm))
    assert (after["AutomationExecutionStatus"], after.get("TriggeredAlarms")) == ("Success", None), (
        f"with the alarm cleared the run ended {after['AutomationExecutionStatus']!r}, "
        f"triggered alarms {after.get('TriggeredAlarms')!r}"
    )
    assert after["AlarmConfiguration"] == {"IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]}, (
        f"execution recorded alarm configuration {after['AlarmConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
