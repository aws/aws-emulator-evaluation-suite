"""deploy-alarm-mute-rule-name-over-255-characters-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-alarm-mute-rule-name-over-255-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Path)`` early-validation rows."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _template(alarm, rule):
    mute = {
        "Name": rule,
        "Rule": {"Schedule": {"Expression": "at(2035-06-01T00:00)", "Duration": "PT1H",
                              "Timezone": "UTC"}},
        "MuteTargets": {"AlarmNames": [alarm]},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Mute": {"Type": "AWS::CloudWatch::AlarmMuteRule", "Properties": mute}},
    })


def _sized(ctx, prefix, length):
    """A unique rule name padded to exactly ``length`` characters."""
    base = ctx.unique_name(prefix)
    return base + "x" * (length - len(base))


def _rules_on(cw, alarm):
    """ARNs of every mute rule ListAlarmMuteRules reports for ``alarm``, across all pages."""
    arns, token = [], None
    while True:
        kw = {"AlarmName": alarm, **({"NextToken": token} if token else {})}
        page = cw.list_alarm_mute_rules(**kw)
        arns += [s["AlarmMuteRuleArn"] for s in page.get("AlarmMuteRuleSummaries", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(arns)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template AlarmMuteRule Name of 256 characters fails property validation and the stack rolls
    back with no rule, while the same template with a 255-character Name deploys and reads back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alarmmuterule.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-xsvc-mutelen-alarm-")
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=ctx.unique_name("Sim2RealMuteLen"), MetricName="Backlog",
        Statistic="Average", Period=60, EvaluationPeriods=1, Threshold=5.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": alarm}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))

    good_rule = _sized(ctx, "sim2real-xsvc-mutelen-good-", 255)
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-mutelen-good-"),
                           _template(alarm, good_rule))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"the 255-character control stack ended {status!r}"
    assert validation_rows(cf, good_id) == [], (
        f"the 255-character Name drew validation rows {validation_rows(cf, good_id)!r}"
    )
    live = cw.get_alarm_mute_rule(AlarmMuteRuleName=good_rule)
    assert live["Name"] == good_rule, f"the control rule reads back as {live['Name']!r}"
    good_arn = live["AlarmMuteRuleArn"]

    bad_rule = _sized(ctx, "sim2real-xsvc-mutelen-bad-", 256)
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-mutelen-bad-"),
                          _template(alarm, bad_rule))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"the 256-character stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want = [("Mute", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Mute/Properties/Name")]
    assert rows == want, f"validation rows {rows!r}, expected {want!r}"
    touched = [e["ResourceStatus"] for e in stack_events(cf, bad_id)
               if e["LogicalResourceId"] == "Mute"]
    assert touched == [], f"the refused rule was provisioned anyway: {touched!r}"

    listed = _rules_on(cw, alarm)
    assert listed == [good_arn], f"mute rules on the alarm are {listed!r}, expected the control only"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
