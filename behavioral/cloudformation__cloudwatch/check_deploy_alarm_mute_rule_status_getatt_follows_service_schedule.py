"""deploy-alarm-mute-rule-status-getatt-follows-service-schedule."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-alarm-mute-rule-status-getatt-follows-service-schedule"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_ARN_RE = r"^arn:aws[a-z-]*:cloudwatch:{region}:{account}:alarm-mute-rule:{name}$"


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


def _template(alarm: str, rule: str, namespace: str, start: str | None) -> str:
    props = {
        "Name": rule,
        "Description": "mutes the check's own alarm",
        "Rule": {"Schedule": {"Expression": "cron(0 * * * *)", "Duration": "PT2H"}},
        "MuteTargets": {"AlarmNames": [{"Ref": "Watched"}]},
        "Status": "EXPIRED",
    }
    if start is not None:
        props["StartDate"] = start
    return json.dumps({
        "Resources": {
            "Watched": {
                "Type": "AWS::CloudWatch::Alarm",
                "Properties": {
                    "AlarmName": alarm, "Namespace": namespace, "MetricName": "Depth",
                    "Statistic": "Maximum", "Period": 60, "EvaluationPeriods": 1,
                    "Threshold": 10, "ComparisonOperator": "GreaterThanThreshold",
                },
            },
            "Mute": {"Type": "AWS::CloudWatch::AlarmMuteRule", "Properties": props},
        },
        "Outputs": {
            "MuteStatus": {"Value": {"Fn::GetAtt": ["Mute", "Status"]}},
            "MuteType": {"Value": {"Fn::GetAtt": ["Mute", "MuteType"]}},
            "MuteArn": {"Value": {"Fn::GetAtt": ["Mute", "Arn"]}},
        },
    })


def _outputs(cf, stack_id: str) -> dict:
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A template's own Status for an AlarmMuteRule is ignored: CloudWatch and GetAtt report the state
    computed from the schedule, SCHEDULED while StartDate lies ahead, then ACTIVE once it is dropped.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-alarmmuterule.html
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-xsvc-mutestat-")
    alarm = ctx.unique_name("sim2real-xsvc-mutestat-alarm-")
    rule = ctx.unique_name("sim2real-xsvc-mutestat-rule-")
    namespace = ctx.unique_name("Sim2RealMuteStatus")
    start = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M")

    box: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(cf, stack, box))
    box["id"] = cf.create_stack(
        StackName=stack, TemplateBody=_template(alarm, rule, namespace, start),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    assert re.match(r"^arn:aws[a-z-]*:cloudformation:", box["id"]), f"StackId {box['id']!r}"
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    first = _outputs(cf, box["id"])
    arn_re = _ARN_RE.format(region=re.escape(ctx.region), account=ctx.account, name=re.escape(rule))
    assert re.match(arn_re, first["MuteArn"]), f"GetAtt Arn {first['MuteArn']!r} is not the rule's ARN"
    live = cw.get_alarm_mute_rule(AlarmMuteRuleName=rule)
    assert live["Status"] == "SCHEDULED", f"a rule starting in 30 days is {live['Status']!r}"
    assert first["MuteStatus"] == live["Status"], (
        f"GetAtt Status {first['MuteStatus']!r} differs from GetAlarmMuteRule {live['Status']!r}"
    )
    assert first["MuteType"] == live["MuteType"], (
        f"GetAtt MuteType {first['MuteType']!r} differs from GetAlarmMuteRule {live['MuteType']!r}"
    )
    assert live["MuteType"].upper() == "RECURRING", (
        f"a cron rule's MuteType is {live['MuteType']!r}, expected RECURRING in any case"
    )

    cf.update_stack(StackName=box["id"], TemplateBody=_template(alarm, rule, namespace, None))
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "UPDATE_COMPLETE", f"dropping StartDate ended {status!r}"
    second = _outputs(cf, box["id"])
    live = cw.get_alarm_mute_rule(AlarmMuteRuleName=rule)
    assert live["Status"] == "ACTIVE", (
        f"an hourly two-hour window with no StartDate is {live['Status']!r}, expected ACTIVE"
    )
    assert second["MuteStatus"] == "ACTIVE", (
        f"GetAtt Status after the update is {second['MuteStatus']!r}, service says ACTIVE"
    )
    assert second["MuteArn"] == first["MuteArn"], "an in-place update changed the rule's ARN"

    cf.delete_stack(StackName=box["id"])
    status = _await_stack(cf, box["id"], _budget(ctx))
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"
    gone = _refusal(lambda: cw.get_alarm_mute_rule(AlarmMuteRuleName=rule))
    assert gone == ("ResourceNotFoundException", ""), f"reading the deleted rule gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
