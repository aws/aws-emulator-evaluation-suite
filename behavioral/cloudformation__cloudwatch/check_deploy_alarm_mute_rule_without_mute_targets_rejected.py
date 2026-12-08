"""deploy-alarm-mute-rule-without-mute-targets-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-alarm-mute-rule-without-mute-targets-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _budget(ctx, fallback: float = 600.0) -> float:
    """Seconds a single stack wait may take: what the runner has left, else ``fallback``."""
    left = ctx.time_left()
    return fallback if left is None else max(60.0, min(fallback, left - 60.0))


def _await_stack(cf, stack_id: str, budget_s: float) -> str:
    """Read the stack status every 2 s until it is one of the settled statuses."""
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, name: str, box: dict) -> None:
    """Delete the stack this check made and raise unless it reaches DELETE_COMPLETE."""
    stack_id = box.get("id")
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            if exc.response["Error"]["Message"] == f"Stack with id {name} does not exist":
                return
            raise
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _await_stack(cf, stack_id, 600.0)
    cf.delete_stack(StackName=stack_id)
    final = _await_stack(cf, stack_id, 600.0)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {name} ended {final!r} on delete")


def _template(alarm: str, rule: str, start: str, targeted: bool) -> str:
    props = {
        "Name": rule,
        "Rule": {"Schedule": {"Expression": "cron(30 2 * * *)", "Duration": "PT30M"}},
        "StartDate": start,
    }
    if targeted:
        props["MuteTargets"] = {"AlarmNames": [{"Ref": "Watched"}]}
    return json.dumps({
        "Resources": {
            "Watched": {
                "Type": "AWS::CloudWatch::Alarm",
                "Properties": {
                    "AlarmName": alarm, "Namespace": "Sim2RealMuteTargets", "MetricName": "Lag",
                    "Statistic": "Average", "Period": 300, "EvaluationPeriods": 2,
                    "Threshold": 5, "ComparisonOperator": "GreaterThanOrEqualToThreshold",
                },
            },
            # the alarm settles first in both variants, so only the rule can fail
            "Mute": {"Type": "AWS::CloudWatch::AlarmMuteRule", "DependsOn": "Watched",
                     "Properties": props},
        },
    })


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _failed_resources(cf, stack_id: str) -> list:
    """Logical ids of the stack's resources that reported CREATE_FAILED, oldest first."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    events = [e for page in pages for e in page["StackEvents"]][::-1]
    return [e["LogicalResourceId"] for e in events
            if e["ResourceStatus"] == "CREATE_FAILED" and e["LogicalResourceId"] != e["StackName"]]


def _launch(ctx, cf, stack: str, template: str) -> str:
    box: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, stack, box))
    box["id"] = cf.create_stack(StackName=stack, TemplateBody=template,
                                Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    assert re.match(r"^arn:aws[a-z-]*:cloudformation:", box["id"]), f"StackId {box['id']!r}"
    return box["id"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AlarmMuteRule declared without MuteTargets fails its resource and rolls the stack back with
    no rule in CloudWatch; the same template naming its alarm in MuteTargets deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alarmmuterule.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    rule = ctx.unique_name("sim2real-xsvc-mutetgt-rule-")
    alarm = ctx.unique_name("sim2real-xsvc-mutetgt-alarm-")
    start = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M")

    bad_name = ctx.unique_name("sim2real-xsvc-mutetgt-bad-")
    bad = _launch(ctx, cf, bad_name, _template(alarm, rule, start, False))
    status = _await_stack(cf, bad, _budget(ctx))
    assert status == "ROLLBACK_COMPLETE", f"a rule with no MuteTargets ended {status!r}"
    failed = _failed_resources(cf, bad)
    assert failed == ["Mute"], f"resources reported CREATE_FAILED: {failed!r}, expected ['Mute']"
    absent = _refusal(lambda: cw.get_alarm_mute_rule(AlarmMuteRuleName=rule))
    assert absent == ("ResourceNotFoundException", ""), f"the refused rule reads as {absent!r}"

    good_name = ctx.unique_name("sim2real-xsvc-mutetgt-good-")
    good = _launch(ctx, cf, good_name, _template(alarm, rule, start, True))
    status = _await_stack(cf, good, _budget(ctx))
    assert status == "CREATE_COMPLETE", f"the same template with MuteTargets ended {status!r}"
    live = cw.get_alarm_mute_rule(AlarmMuteRuleName=rule)
    assert live["MuteTargets"]["AlarmNames"] == [alarm], (
        f"the deployed rule mutes {live['MuteTargets']!r}, expected only {alarm!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
