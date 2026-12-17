"""deploy-alarm-mute-rule-last-updated-getatt-tracks-service-value."""
from __future__ import annotations

import datetime
import json
import time

from behavioral_harness import tags

CHECK = "deploy-alarm-mute-rule-last-updated-getatt-tracks-service-value"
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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _rules_on(cw, alarm):
    """ARNs of every mute rule ListAlarmMuteRules reports for ``alarm``, across all pages."""
    arns, token = [], None
    while True:
        kw = {"AlarmName": alarm, **({"NextToken": token} if token else {})}
        page = cw.list_alarm_mute_rules(**kw)
        arns += [s["AlarmMuteRuleArn"] for s in page.get("AlarmMuteRuleSummaries", [])]
        token = page.get("NextToken")
        if not token:
            return arns


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, failing past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


# A value the template offers for the read-only attribute; the service must not take it.
_OFFERED = "2001-02-03T04:05:06Z"


def _template(alarm, rule, note):
    mute = {
        "Name": rule,
        "Description": note,
        "Rule": {"Schedule": {"Expression": "at(2035-06-01T00:00)", "Duration": "PT1H",
                              "Timezone": "UTC"}},
        "MuteTargets": {"AlarmNames": [alarm]},
        "LastUpdatedTimestamp": _OFFERED,
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Mute": {"Type": "AWS::CloudWatch::AlarmMuteRule", "Properties": mute}},
        "Outputs": {
            "Updated": {"Value": {"Fn::GetAtt": ["Mute", "LastUpdatedTimestamp"]}},
            "RuleArn": {"Value": {"Fn::GetAtt": ["Mute", "Arn"]}},
        },
    })


def _instant(text):
    """The GetAtt timestamp text as an aware UTC datetime."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AlarmMuteRule's LastUpdatedTimestamp is service-set: GetAtt equals GetAlarmMuteRule, never
    the template's offered value, and advances with the service's after an in-place update.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alarmmuterule.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-xsvc-mutelut-")
    alarm = ctx.unique_name("sim2real-xsvc-mutelut-alarm-")
    rule = ctx.unique_name("sim2real-xsvc-mutelut-rule-")

    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=ctx.unique_name("Sim2RealMuteLut"), MetricName="Backlog",
        Statistic="Average", Period=60, EvaluationPeriods=1, Threshold=5.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": alarm}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))

    stack_id = create_stack(ctx, cf, stack, _template(alarm, rule, "first revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    first = stack_outputs(cf, stack_id)
    live = cw.get_alarm_mute_rule(AlarmMuteRuleName=rule)
    assert first["RuleArn"] == live["AlarmMuteRuleArn"], (
        f"GetAtt Arn {first['RuleArn']!r} differs from {live['AlarmMuteRuleArn']!r}"
    )
    assert live["Description"] == "first revision", f"Description {live['Description']!r}"
    offered = _instant(_OFFERED)
    assert live["LastUpdatedTimestamp"] != offered, (
        f"the service took the template's LastUpdatedTimestamp {live['LastUpdatedTimestamp']!r}"
    )
    assert _instant(first["Updated"]) == live["LastUpdatedTimestamp"], (
        f"GetAtt LastUpdatedTimestamp {first['Updated']!r} differs from GetAlarmMuteRule "
        f"{live['LastUpdatedTimestamp']!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(alarm, rule, "second revision"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    second = stack_outputs(cf, stack_id)
    after = cw.get_alarm_mute_rule(AlarmMuteRuleName=rule)
    assert after["Description"] == "second revision", (
        f"the update left Description {after['Description']!r}"
    )
    assert after["LastUpdatedTimestamp"] > live["LastUpdatedTimestamp"], (
        f"LastUpdatedTimestamp went from {live['LastUpdatedTimestamp']!r} to "
        f"{after['LastUpdatedTimestamp']!r} across an update"
    )
    assert _instant(second["Updated"]) == after["LastUpdatedTimestamp"], (
        f"GetAtt LastUpdatedTimestamp after the update {second['Updated']!r} differs from "
        f"GetAlarmMuteRule {after['LastUpdatedTimestamp']!r}"
    )
    assert second["RuleArn"] == first["RuleArn"], (
        f"an in-place update changed the Arn from {first['RuleArn']!r} to {second['RuleArn']!r}"
    )

    assert _rules_on(cw, alarm) == [first["RuleArn"]], (
        f"the alarm lists mute rules {_rules_on(cw, alarm)!r}, expected the stack's rule only"
    )
    delete_stack(cf, stack_id)
    left = until(lambda: _rules_on(cw, alarm), lambda arns: arns == [])
    assert left == [], f"the alarm still lists mute rules {left!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
