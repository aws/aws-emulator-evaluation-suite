"""automation-start-with-alarm-in-alarm-state-rejected-even-when-poll-failure-ignored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-start-with-alarm-in-alarm-state-rejected-even-when-poll-failure-ignored"
GROUP = "alarm-gated-automation"
SERVICES = ["cloudwatch", "ssm"]

_DONE = ("Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
         "CompletedWithFailure", "Exited")


def _rejected_with(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; raises itself if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected StartAutomationExecution to be refused, it returned {answer!r}")


def _delete(fn, *missing: str):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _wait_terminal(ssm, execution_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        body = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if body["AutomationExecutionStatus"] in _DONE:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution did not finish in {budget_s}s: {body['AutomationExecutionStatus']!r}")
        time.sleep(2)


def _cancel_if_running(ssm, execution_id: str) -> None:
    body = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
    if body["AutomationExecutionStatus"] not in _DONE:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _wait_terminal(ssm, execution_id, 90)


def _runbook_executions(ssm, name: str) -> list[str]:
    found = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [name]}]):
        found += [m["AutomationExecutionId"] for m in page["AutomationExecutionMetadataList"]
                  if m["DocumentName"] == name]
    return found


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A start whose monitored alarm reads ALARM is refused whatever IgnorePollAlarmFailure says,
    since that flag only covers an unreadable state; once the alarm reads OK the same start runs.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_AlarmConfiguration.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    doc = ctx.unique_name("sim2real-xsvc-alarmstate-rb-")
    alarm = ctx.unique_name("sim2real-xsvc-alarmstate-")

    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="YAML",
        Content="\n".join([
            "schemaVersion: '0.3'",
            "mainSteps:",
            "  - name: hold",
            "    action: aws:sleep",
            "    inputs:",
            "      Duration: PT3S",
        ]),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_delete(lambda: ssm.delete_document(Name=doc, Force=True), "InvalidDocument"))

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/AlarmState", MetricName="Errors", Statistic="Maximum",
        Period=60, EvaluationPeriods=1, Threshold=0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_delete(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    cw.set_alarm_state(AlarmName=alarm, StateValue="ALARM", StateReason="forced for the check")
    state = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"]
    assert state == "ALARM", f"SetAlarmState ALARM left the alarm in {state!r}"

    config = {"IgnorePollAlarmFailure": True, "Alarms": [{"Name": alarm}]}
    expected = (
        "InvalidAutomationExecutionParametersException",
        f"The following Cloudwatch alarm(s) were not in a compliant state: {alarm} in state: ALARM",
    )
    got = _rejected_with(lambda: ssm.start_automation_execution(
        DocumentName=doc, AlarmConfiguration=config))
    assert got == expected, f"start with IgnorePollAlarmFailure=true and an ALARM alarm gave {got!r}"
    got = _rejected_with(lambda: ssm.start_automation_execution(
        DocumentName=doc, AlarmConfiguration={**config, "IgnorePollAlarmFailure": False}))
    assert got == expected, f"start with IgnorePollAlarmFailure=false and an ALARM alarm gave {got!r}"
    listed = _runbook_executions(ssm, doc)
    assert listed == [], f"refused starts must leave no execution of the runbook, found {listed!r}"

    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="cleared for the check")
    state = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"]
    assert state == "OK", f"SetAlarmState OK left the alarm in {state!r}"

    execution_id = ssm.start_automation_execution(
        DocumentName=doc, AlarmConfiguration=config)["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=execution_id: _cancel_if_running(ssm, i))
    body = _wait_terminal(ssm, execution_id, 180)
    assert body["AutomationExecutionStatus"] == "Success", (
        f"start with the alarm OK ended {body['AutomationExecutionStatus']!r}: {body.get('FailureMessage')!r}")
    assert not body.get("TriggeredAlarms"), f"TriggeredAlarms on a clean run: {body.get('TriggeredAlarms')!r}"
    listed = _runbook_executions(ssm, doc)
    assert listed == [execution_id], f"runbook executions after the accepted start: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
