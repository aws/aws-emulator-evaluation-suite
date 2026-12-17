"""stack-create-naming-an-existing-alarm-stops-in-name-conflict-validation-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "stack-create-naming-an-existing-alarm-stops-in-name-conflict-validation-rejected"
GROUP = "stack-create"
SERVICES = ["cloudformation", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _alarm_template(alarm: str, threshold: float) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Watch": {"Type": "AWS::CloudWatch::Alarm", "Properties": {
            "AlarmName": alarm, "Namespace": "Sim2Real/Validation", "MetricName": "Depth",
            "Statistic": "Maximum", "Period": 60, "EvaluationPeriods": 1,
            "Threshold": threshold, "ComparisonOperator": "GreaterThanThreshold",
        }}},
    })


def _status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _settled(cfn, stack_id: str, budget_s: float) -> str:
    """The stack's status once nothing is in progress on it; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    if _settled(cfn, stack_id, 600) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settled(cfn, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise RuntimeError(f"stack delete ended {final}")


def _launch(ctx, cfn, body: str, **extra) -> str:
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cfnval-"),
                                TemplateBody=body, Tags=_LABEL, **extra)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    return stack_id


def _resource_statuses(cfn, stack_id: str, logical: str) -> list[str]:
    """ResourceStatus of every event of ``logical``, oldest first."""
    found = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        found.extend(e["ResourceStatus"] for e in page["StackEvents"]
                     if e["LogicalResourceId"] == logical)
    return found[::-1]


def _validation_findings(cfn, stack_id: str) -> list[tuple]:
    """``(logical id, type, validation, status, mode, reason)`` of each VALIDATION_ERROR event."""
    rows, token = [], None
    while True:
        page = cfn.describe_events(StackName=stack_id, **({"NextToken": token} if token else {}))
        rows.extend((e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                     e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                     e.get("ValidationStatusReason"))
                    for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        token = page.get("NextToken")
        if not token:
            return rows


def _threshold(cw, alarm: str) -> list[float]:
    return [a["Threshold"] for a in cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack declaring an alarm under a name already in use stops in pre-deployment validation,
    which runs unless DisableValidation is set, and the existing alarm keeps its configuration.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cfn, cw = ctx.client("cloudformation"), ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-xsvc-cfnval-")
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/Validation", MetricName="Depth", Statistic="Maximum",
        Period=60, EvaluationPeriods=1, Threshold=5.0, ComparisonOperator="GreaterThanThreshold",
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))
    assert _threshold(cw, alarm) == [5.0], f"the alarm created first reads {_threshold(cw, alarm)!r}"

    fresh = ctx.unique_name("sim2real-xsvc-cfnval-")
    control = _launch(ctx, cfn, _alarm_template(fresh, 9.0))
    control_end = _settled(cfn, control, 600)
    assert control_end == "CREATE_COMPLETE", f"the stack naming a fresh alarm ended {control_end!r}"
    assert _threshold(cw, fresh) == [9.0], (
        f"the stack's alarm must read back from CloudWatch: threshold {_threshold(cw, fresh)!r}")
    _drop_stack(cfn, control)
    assert _threshold(cw, fresh) == [], (
        f"deleting the stack must delete its alarm: threshold {_threshold(cw, fresh)!r}")

    checked = _launch(ctx, cfn, _alarm_template(alarm, 9.0))
    end = _settled(cfn, checked, 600)
    events = _resource_statuses(cfn, checked, "Watch")
    findings = _validation_findings(cfn, checked)
    assert end == "ROLLBACK_COMPLETE", f"the validated create ended {end!r}"
    assert events == [], f"validation must stop the create before Watch is provisioned: {events!r}"
    assert findings == [("Watch", "AWS::CloudWatch::Alarm", "NAME_CONFLICT_VALIDATION", "FAILED",
                         "FAIL", f"Resource of type 'AWS::CloudWatch::Alarm' with identifier "
                                 f"'{alarm}' already exists.")], (
        f"validation findings of the create: {findings!r}")
    assert _threshold(cw, alarm) == [5.0], (
        f"the refused create must leave the alarm as it was: threshold {_threshold(cw, alarm)!r}")

    unchecked = _launch(ctx, cfn, _alarm_template(alarm, 9.0), DisableValidation=True)
    end2 = _settled(cfn, unchecked, 600)
    assert end2 == "ROLLBACK_COMPLETE", f"the create with validation disabled ended {end2!r}"
    events2 = _resource_statuses(cfn, unchecked, "Watch")
    assert "CREATE_FAILED" in events2, (
        f"with validation disabled the handler must attempt Watch and fail: {events2!r}")
    findings2 = _validation_findings(cfn, unchecked)
    assert findings2 == [], f"validation ran although it was disabled: {findings2!r}"
    assert _threshold(cw, alarm) == [5.0], (
        f"the failed attempt must leave the alarm as it was: threshold {_threshold(cw, alarm)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
