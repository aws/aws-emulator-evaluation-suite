"""monitored-alarm-entering-alarm-cancels-the-running-automation-before-its-next-step."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitored-alarm-entering-alarm-cancels-the-running-automation-before-its-next-step"
GROUP = "automation-alarm"
SERVICES = ["cloudwatch", "ssm"]

_RUN_BUDGET_S = 420.0
# The first step outlasts the run budget, so only the alarm can end it early.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "A long pause followed by a short one.",
    "mainSteps": [
        {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT15M"}},
        {"name": "after", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
    ],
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


def _budget(ctx) -> float:
    left = ctx.time_left()
    return _RUN_BUDGET_S if left is None else min(_RUN_BUDGET_S, max(5.0, left - 45.0))


def _poll(ctx, read, done, what: str):
    deadline = time.monotonic() + _budget(ctx)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


@tags("axis:happy-path", "cap:c4", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """An automation monitoring a CloudWatch alarm is cancelled when the alarm enters ALARM mid-run:
    the running step is cancelled, the next never starts, and the execution names the alarm.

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

    execution_id = ssm.start_automation_execution(
        DocumentName=runbook, AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]},
    )["AutomationExecutionId"]

    def stop() -> None:
        if _execution(ssm, execution_id)["AutomationExecutionStatus"] not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
            _poll(ctx, lambda: _execution(ssm, execution_id)["AutomationExecutionStatus"],
                  lambda s: s in _TERMINAL, "the cancelled execution did not finish")

    ctx.on_cleanup(stop)

    def hold_status(run: dict) -> str | None:
        steps = {s["StepName"]: s["StepStatus"] for s in run.get("StepExecutions", [])}
        return steps.get("hold")

    _poll(ctx, lambda: _execution(ssm, execution_id),
          lambda r: hold_status(r) == "InProgress" or r["AutomationExecutionStatus"] in _TERMINAL,
          "the first step never started")
    cw.set_alarm_state(AlarmName=alarm, StateValue="ALARM", StateReason="Raised during the run.")

    final = _poll(ctx, lambda: _execution(ssm, execution_id),
                  lambda r: r["AutomationExecutionStatus"] in _TERMINAL,
                  "the execution did not end after its alarm entered ALARM")
    outcome = (final["AutomationExecutionStatus"], final.get("FailureMessage"))
    assert outcome == ("Cancelled", "Cancelled due to Alarm(s)"), (
        f"execution ended {outcome!r}, expected a cancel by the alarm"
    )
    assert final.get("TriggeredAlarms") == [{"Name": alarm, "State": "ALARM"}], (
        f"execution triggered alarms {final.get('TriggeredAlarms')!r}"
    )
    steps = [(s["StepName"], s["StepStatus"]) for s in final.get("StepExecutions", [])]
    assert steps == [("hold", "Cancelled"), ("after", "Pending")], f"steps ended as {steps!r}"

    listed = [m for page in ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "ExecutionId", "Values": [execution_id]}]) for m in page["AutomationExecutionMetadataList"]]
    seen = [(m["AutomationExecutionStatus"], m.get("TriggeredAlarms")) for m in listed]
    assert seen == [("Cancelled", [{"Name": alarm, "State": "ALARM"}])], (
        f"DescribeAutomationExecutions listed the run as {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
