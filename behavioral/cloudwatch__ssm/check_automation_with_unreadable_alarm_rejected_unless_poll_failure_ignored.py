"""automation-with-unreadable-alarm-rejected-unless-poll-failure-ignored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-with-unreadable-alarm-rejected-unless-poll-failure-ignored"
GROUP = "alarm-gated-automation"
SERVICES = ["cloudwatch", "ssm"]

_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
             "CompletedWithFailure", "Exited"}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the start was accepted, expected a refusal: {result!r}")


def _guarded(fn, *gone: str):
    """A teardown that treats only ``gone`` codes as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _settle(ssm, execution_id: str, budget_s: float) -> dict:
    """Poll one automation execution until it reaches a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _TERMINAL:
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {ex['AutomationExecutionStatus']!r} after {budget_s}s")
        time.sleep(2)


def _halt(ssm, execution_id: str) -> None:
    """Cancel an execution that is still running and wait until it is terminal."""
    status = ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
    if status not in _TERMINAL:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _settle(ssm, execution_id, 90)


def _executions_of(ssm, document: str) -> set[str]:
    ids: set[str] = set()
    pages = ssm.get_paginator("describe_automation_executions").paginate(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}])
    for page in pages:
        ids.update(m["AutomationExecutionId"] for m in page["AutomationExecutionMetadataList"]
                   if m["DocumentName"] == document)
    return ids


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With IgnorePollAlarmFailure false, an automation whose alarm state cannot be read is refused
    at start; with it true the same runbook runs, and once the alarm exists the strict start runs too.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-cw-alarm-monitoring.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_AlarmConfiguration.html
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    runbook = ctx.unique_name("sim2real-xsvc-gate-rb-")
    alarm = ctx.unique_name("sim2real-xsvc-gate-alarm-")

    ssm.create_document(
        Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps({"schemaVersion": "0.3", "mainSteps": [
            {"name": "pause", "action": "aws:sleep", "inputs": {"Duration": "PT2S"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: ssm.delete_document(Name=runbook, Force=True),
                            "InvalidDocument"))

    def start(ignore: bool):
        return ssm.start_automation_execution(
            DocumentName=runbook,
            AlarmConfiguration={"IgnorePollAlarmFailure": ignore, "Alarms": [{"Name": alarm}]})

    # The alarm does not exist yet, so its state cannot be retrieved.
    lenient = start(True)["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=lenient: _halt(ssm, i))
    done = _settle(ssm, lenient, 180)
    assert done["AutomationExecutionStatus"] == "Success", (
        f"IgnorePollAlarmFailure=true should let the runbook run, got {done['AutomationExecutionStatus']!r}"
        f" ({done.get('FailureMessage')!r})")
    assert done["AlarmConfiguration"] == {"IgnorePollAlarmFailure": True, "Alarms": [{"Name": alarm}]}, (
        f"execution carries alarm configuration {done.get('AlarmConfiguration')!r}")
    assert not done.get("TriggeredAlarms"), f"no alarm fired, yet TriggeredAlarms={done.get('TriggeredAlarms')!r}"

    got = _refusal(lambda: start(False))
    assert got == (
        "InvalidAutomationExecutionParametersException",
        f"The following Cloudwatch alarm(s) were not in a compliant state: {alarm} in state: UNKNOWN",
    ), f"strict start with an unreadable alarm answered {got!r}"

    seen = _executions_of(ssm, runbook)
    assert seen == {lenient}, (
        f"the refused start must create no execution; runbook executions are {sorted(seen)!r}")

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/AlarmGate", MetricName="Signal", Statistic="Sum",
        Period=60, EvaluationPeriods=1, Threshold=1, ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    state = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"]
    assert state == "INSUFFICIENT_DATA", f"a new alarm with no data reads {state!r}"

    strict = start(False)["AutomationExecutionId"]
    ctx.on_cleanup(lambda i=strict: _halt(ssm, i))
    final = _settle(ssm, strict, 180)
    assert final["AutomationExecutionStatus"] == "Success", (
        f"a readable INSUFFICIENT_DATA alarm should not block, got {final['AutomationExecutionStatus']!r}"
        f" ({final.get('FailureMessage')!r})")
    seen = _executions_of(ssm, runbook)
    assert seen == {lenient, strict}, f"runbook executions are {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
