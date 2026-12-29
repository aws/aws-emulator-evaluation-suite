"""rate-controlled-start-rejected-while-its-alarm-is-in-alarm."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rate-controlled-start-rejected-while-its-alarm-is-in-alarm"
GROUP = "automation-alarm-monitoring"
SERVICES = ["cloudwatch", "ssm"]

_DONE = frozenset({"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithSuccess",
                   "CompletedWithFailure", "Exited"})
_LABELS = ["alpha", "beta"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the start to be refused, but it returned {result!r}")


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 90.0))


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "A short hold per target label",
        "parameters": {"Label": {"type": "String"}},
        "mainSteps": [
            {"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"},
             "isEnd": True},
        ],
    })


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _wait_done(ssm, execution_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        ex = _execution(ssm, execution_id)
        if ex["AutomationExecutionStatus"] in _DONE:
            return ex
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {ex['AutomationExecutionStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _runs_of(ssm, document: str) -> list:
    """Every execution of ``document``, parents and children alike."""
    out = []
    for page in ssm.get_paginator("describe_automation_executions").paginate(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [document]}]):
        out.extend(m for m in page["AutomationExecutionMetadataList"]
                   if m["DocumentName"] == document)
    return out


def _stop_if_running(ssm, execution_id: str) -> None:
    """Cancel the execution unless it already ended, then wait until it has."""
    if _execution(ssm, execution_id)["AutomationExecutionStatus"] in _DONE:
        return
    ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
    _wait_done(ssm, execution_id, 120.0)


def _stop_runs_of(ssm, document: str) -> None:
    for meta in _runs_of(ssm, document):
        _stop_if_running(ssm, meta["AutomationExecutionId"])


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rate-controlled start whose monitored alarm reads ALARM is refused with
    InvalidAutomationExecutionParametersException and starts no target; once the alarm reads OK
    the identical start runs every target to Success.
    """
    ssm = ctx.client("ssm")
    cw = ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-xsvc-rategate-")
    document = ctx.unique_name("sim2real-xsvc-rategate-doc-")

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/RateGate", MetricName="Signal",
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    ssm.create_document(Name=document, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_runbook(), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    # Also stops a start that was wrongly accepted, before the runbook is deleted.
    ctx.on_cleanup(lambda: _stop_runs_of(ssm, document))

    def start() -> str:
        execution_id = ssm.start_automation_execution(
            DocumentName=document, TargetParameterName="Label",
            Targets=[{"Key": "ParameterValues", "Values": _LABELS}],
            MaxConcurrency="1", MaxErrors="0",
            AlarmConfiguration={"IgnorePollAlarmFailure": False, "Alarms": [{"Name": alarm}]},
        )["AutomationExecutionId"]
        assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                            execution_id), f"AutomationExecutionId was {execution_id!r}"
        return execution_id

    cw.set_alarm_state(AlarmName=alarm, StateValue="ALARM", StateReason="signal breached")
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"] != "ALARM":
        if time.monotonic() > deadline:
            raise AssertionError("alarm never read ALARM after SetAlarmState")
        time.sleep(1)

    got = _refusal(start)
    assert got == (
        "InvalidAutomationExecutionParametersException",
        f"The following Cloudwatch alarm(s) were not in a compliant state: {alarm} in state: ALARM",
    ), f"refusal was {got!r}"
    runs = _runs_of(ssm, document)
    assert runs == [], f"a refused start still left executions: {runs!r}"

    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="signal recovered")
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"] != "OK":
        if time.monotonic() > deadline:
            raise AssertionError("alarm never read OK after SetAlarmState")
        time.sleep(1)

    parent_id = start()
    parent = _wait_done(ssm, parent_id, _cap(ctx, 300.0))
    assert parent["AutomationExecutionStatus"] == "Success", (
        f"the identical start under an OK alarm ended {parent['AutomationExecutionStatus']!r}")
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while True:
        children = sorted(m["AutomationExecutionStatus"] for m in _runs_of(ssm, document)
                          if m.get("ParentAutomationExecutionId") == parent_id)
        if len(children) == len(_LABELS):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"children of the accepted start were {children!r}")
        time.sleep(2)
    assert children == ["Success"] * len(_LABELS), f"children ended {children!r}"
    # Listed again long after the refusal: a refused start that was listed late would show here.
    strays = [m["AutomationExecutionId"] for m in _runs_of(ssm, document)
              if parent_id not in (m["AutomationExecutionId"], m.get("ParentAutomationExecutionId"))]
    assert strays == [], f"executions outside the accepted start: {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
