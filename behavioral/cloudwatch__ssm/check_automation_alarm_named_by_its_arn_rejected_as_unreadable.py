"""automation-alarm-named-by-its-arn-rejected-as-unreadable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-alarm-named-by-its-arn-rejected-as-unreadable"
GROUP = "alarm-gated-automation"
SERVICES = ["cloudwatch", "ssm"]

_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
         "CompletedWithFailure", "Exited"}


def _undo(call, *absent: str):
    """Cleanup that runs ``call``; only the resource's ``absent`` codes count as already gone."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return cleanup


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` gets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartAutomationExecution was accepted, expected a refusal: {answer!r}")


def _finished(ctx, ssm, run_id: str) -> dict:
    """Read one execution until its status is terminal, within the check's remaining time."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _DONE:
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {ex['AutomationExecutionStatus']!r} after {cap:.0f}s")
        time.sleep(2.0)


def _stop(ctx, ssm, run_id: str) -> None:
    """Cancel the execution if it still runs, then wait for its terminal status."""
    ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
    if ex["AutomationExecutionStatus"] not in _DONE:
        ssm.stop_automation_execution(AutomationExecutionId=run_id, Type="Cancel")
        _finished(ctx, ssm, run_id)


def _runs_of(ssm, runbook: str) -> set[str]:
    """Ids of every execution of ``runbook``, across all pages."""
    found: set[str] = set()
    for page in ssm.get_paginator("describe_automation_executions").paginate(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [runbook]}]):
        found.update(e["AutomationExecutionId"] for e in page["AutomationExecutionMetadataList"]
                     if e["DocumentName"] == runbook)
    return found


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DescribeAlarms reports an AlarmArn naming the alarm, yet an automation's AlarmConfiguration
    given that ARN cannot read the alarm and is refused; the alarm's name starts the same runbook.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_MetricAlarm.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_Alarm.html
    """
    cw = ctx.client("cloudwatch")
    ssm = ctx.client("ssm")
    alarm = ctx.unique_name("sim2real-xsvc-arnref-alarm-")
    runbook = ctx.unique_name("sim2real-xsvc-arnref-rb-")

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/ArnReference", MetricName="Quiet", Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=5.0, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    deadline = time.monotonic() + 60.0
    listed = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    while not listed and time.monotonic() < deadline:
        time.sleep(2.0)
        listed = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    assert [a["AlarmName"] for a in listed] == [alarm], f"DescribeAlarms by name returned {listed!r}"
    alarm_arn = listed[0].get("AlarmArn")
    assert isinstance(alarm_arn, str) and re.fullmatch(
        rf"arn:aws[a-z-]*:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(alarm)}",
        alarm_arn,
    ), f"AlarmArn {alarm_arn!r} is not this account's alarm ARN ending in the alarm's name"

    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps({"schemaVersion": "0.3", "mainSteps": [
            {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=runbook, Force=True), "InvalidDocument"))

    def start(reference: str):
        return ssm.start_automation_execution(
            DocumentName=runbook,
            AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": reference}]})

    got = _refused(lambda: start(alarm_arn))
    assert got == (
        "InvalidAutomationExecutionParametersException",
        f"The following Cloudwatch alarm(s) were not in a compliant state: {alarm_arn} in state: UNKNOWN",
    ), f"an alarm given by its ARN answered {got!r}"

    before = _runs_of(ssm, runbook)
    control = start(alarm)["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=control: _stop(ctx, ssm, i))
    assert isinstance(control, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", control
    ), f"AutomationExecutionId {control!r} is not a 36-character execution id"
    assert control not in before, f"the started execution reuses an id listed before it: {control!r}"
    done = _finished(ctx, ssm, control)
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the runbook gated by the alarm's name ended {done['AutomationExecutionStatus']!r} "
        f"({done.get('FailureMessage')!r})")
    assert done.get("AlarmConfiguration") == {
        "IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]}, (
        f"the execution records alarm configuration {done.get('AlarmConfiguration')!r}")
    assert not done.get("TriggeredAlarms"), f"a quiet alarm triggered {done.get('TriggeredAlarms')!r}"

    # The listing can trail the start: read until the control appears, then compare the set.
    deadline = time.monotonic() + 60.0
    runs = _runs_of(ssm, runbook)
    while control not in runs and time.monotonic() < deadline:
        time.sleep(2.0)
        runs = _runs_of(ssm, runbook)
    assert runs == {control}, (
        f"the refused start must leave no execution; the runbook has {len(runs)} execution(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
